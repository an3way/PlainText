// Decrypts TLS connections for which the person has the keys. Without them it is not possible:
// this is no attack on the encryption, it only does what the browser itself did.
import { concat, splitMessages, tlsRecords } from '../parse/handshake.js';
import { joinBytes } from '../parse/stream.js';

const MAX_STREAM = 64 * 1024 * 1024;
const CHANGE_CIPHER = 20;
const HANDSHAKE = 22;
const DATA = 23;
const FINISHED = 20;
const KEY_UPDATE = 24;

// Only AES-GCM, because the browser can calculate it itself.
const TLS13 = { 0x1301: ['SHA-256', 16], 0x1302: ['SHA-384', 32] };
const TLS12 = {
  0x009c: ['SHA-256', 16], 0x009d: ['SHA-384', 32], 0x009e: ['SHA-256', 16], 0x009f: ['SHA-384', 32],
  0xc02b: ['SHA-256', 16], 0xc02c: ['SHA-384', 32], 0xc02f: ['SHA-256', 16], 0xc030: ['SHA-384', 32],
};

const text = value => new TextEncoder().encode(value);
const hex = data => Array.from(data, b => b.toString(16).padStart(2, '0')).join('');
const aesKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);

async function hmac(hash, key, data) {
  const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, data));
}

async function open(key, nonce, additionalData, data) {
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData }, key, data));
  } catch {
    return null; // wrong key or damaged record
  }
}

/* ---------- TLS 1.3 ---------- */
async function expandLabel(hash, secret, label, length) {
  const name = text('tls13 ' + label);
  return (await hmac(hash, secret, Uint8Array.from([length >> 8, length & 255, name.length, ...name, 0, 1]))).subarray(0, length);
}

async function secretToKeys([hash, size], secret) {
  return { secret, count: 0, key: await aesKey(await expandLabel(hash, secret, 'key', size)), iv: await expandLabel(hash, secret, 'iv', 12) };
}

// The number of the record is mixed into the IV, so no two records use the same one.
function nonceFor(iv, count) {
  const nonce = Uint8Array.from(iv);
  for (let i = 0, rest = count; i < 6; i++, rest = Math.floor(rest / 256)) nonce[11 - i] ^= rest % 256;
  return nonce;
}

async function open13(stream, suite, handshakeSecret, dataSecret) {
  let keys = await secretToKeys(suite, handshakeSecret);
  let isHandshake = true;
  let handshake = [];
  const parts = [];
  for (const { type, start, header, data } of tlsRecords(stream)) {
    if (type !== DATA) continue;
    const opened = await open(keys.key, nonceFor(keys.iv, keys.count), header, data);
    if (!opened) {
      if (isHandshake && keys.count === 0) continue; // early data has its own key
      break;
    }
    keys.count++;
    let end = opened.length;
    while (end > 0 && opened[end - 1] === 0) end--; // padding hides the real length
    const inner = opened[end - 1];
    const content = opened.subarray(0, end - 1);
    if (inner === DATA) parts.push({ start, data: content });
    if (inner !== HANDSHAKE) continue;
    handshake.push(content);
    const messages = splitMessages(concat(handshake));
    if (isHandshake && messages.some(m => m.type === FINISHED)) {
      isHandshake = false;
      handshake = [];
      keys = await secretToKeys(suite, dataSecret);
    } else if (!isHandshake) {
      handshake = [];
      if (messages.some(m => m.type === KEY_UPDATE)) keys = await secretToKeys(suite, await expandLabel(suite[0], keys.secret, 'traffic upd', keys.secret.length));
    }
  }
  return parts;
}

/* ---------- TLS 1.2 ---------- */
async function keyBlock(hash, master, seed, length) {
  const parts = [];
  let a = seed;
  for (let size = 0; size < length; size += parts.at(-1).length) {
    a = await hmac(hash, master, a);
    parts.push(await hmac(hash, master, concat([a, seed])));
  }
  return concat(parts);
}

async function open12(stream, key, salt) {
  let isEncrypted = false;
  let count = 0;
  const parts = [];
  for (const { type, start, header, data } of tlsRecords(stream)) {
    if (type === CHANGE_CIPHER) {
      isEncrypted = true;
      count = 0;
      continue;
    }
    if (!isEncrypted) continue;
    const size = data.length - 24; // 8 bytes of the nonce in front, 16 bytes of the check at the end
    if (size < 0) break;
    const about = new Uint8Array(13);
    new DataView(about.buffer).setBigUint64(0, BigInt(count++));
    about.set([header[0], header[1], header[2], size >> 8, size & 255], 8);
    const opened = await open(key, concat([salt, data.subarray(0, 8)]), about, data.subarray(8));
    if (!opened) break;
    if (type === DATA) parts.push({ start, data: opened });
  }
  return parts;
}

/* ---------- connections ---------- */
// The readable data as one stream. packetAt still leads to the original packets.
function join(parts, source) {
  const starts = [];
  let size = 0;
  for (const part of parts) {
    starts.push(size);
    size += part.data.length;
  }
  return {
    data: concat(parts.map(part => part.data)),
    packetAt(offset) {
      const i = starts.findLastIndex(start => start <= offset);
      return source.packetAt(i < 0 ? 0 : parts[i].start);
    },
  };
}

// Returns null when it worked, otherwise why not.
async function decryptConnection(c, keys) {
  const random = c.hello && hex(c.hello.random);
  const secrets = random && keys.get(random);
  if (!secrets) return 'no key';
  const { cipher, random: serverRandom } = c.server.tls ?? {};
  const [client, server] = [true, false].map(side => joinBytes(c.list.filter(p => p.fromClient === side), MAX_STREAM));
  let opened;
  if (TLS13[cipher]) {
    const labels = ['CLIENT_HANDSHAKE_TRAFFIC_SECRET', 'CLIENT_TRAFFIC_SECRET_0', 'SERVER_HANDSHAKE_TRAFFIC_SECRET', 'SERVER_TRAFFIC_SECRET_0'];
    const [c1, c2, s1, s2] = labels.map(label => secrets[label]);
    if (!c1 || !c2 || !s1 || !s2) return 'no key';
    opened = [await open13(client.data, TLS13[cipher], c1, c2), await open13(server.data, TLS13[cipher], s1, s2)];
  } else if (TLS12[cipher]) {
    const master = secrets.CLIENT_RANDOM;
    if (!master) return 'no key';
    const [hash, size] = TLS12[cipher];
    const block = await keyBlock(hash, master, concat([text('key expansion'), serverRandom, c.hello.random]), 2 * size + 8);
    const part = (start, length) => block.subarray(start, start + length);
    opened = [
      await open12(client.data, await aesKey(part(0, size)), part(2 * size, 4)),
      await open12(server.data, await aesKey(part(size, size)), part(2 * size + 4, 4)),
    ];
  } else return 'unsupported cipher';
  if (!opened[0].length && !opened[1].length) return 'nothing opened';
  c.plain = { client: join(opened[0], client), server: join(opened[1], server) };
  return null;
}

// Returns how many connections were opened and why others were not.
export async function decryptAll(connections, keys) {
  const result = { opened: 0, 'no key': 0, 'unsupported cipher': 0, 'nothing opened': 0 };
  for (const c of connections) {
    if (!c.tls) continue;
    const problem = await decryptConnection(c, keys);
    if (problem) result[problem]++;
    else result.opened++;
  }
  return result;
}
