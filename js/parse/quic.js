// QUIC: the faster way to open HTTPS sites, over UDP. Its first packets are encrypted with a key
// that is calculated from the packet itself (RFC 9001). So everybody can open them. This keeps
// old network devices from changing them, it does not keep anything secret.
import { concat } from './handshake.js';
import { readHello } from './tls.js';

const VERSIONS = {
  1: { salt: '38762cf7f55934b34d179ae6a4c80cadccbb7f0a', prefix: 'quic', initial: 0 },
  0x6b3343cf: { salt: '0dede3def700a6db819381be6e269dcbf9bd2ed9', prefix: 'quicv2', initial: 1 },
};
const MAX_PACKETS = 20; // per connection, a ClientHello needs only a few
const MAX_HELLO = 65536;

const fromHex = text => Uint8Array.from(text.match(/../g), pair => parseInt(pair, 16));
const u32 = (data, offset) => (data[offset] << 24 | data[offset + 1] << 16 | data[offset + 2] << 8 | data[offset + 3]) >>> 0;

// Numbers with a flexible length: the first two bits say how many bytes there are.
function readNumber(data, offset) {
  const size = 1 << (data[offset] >> 6);
  if (!(offset + size <= data.length)) return null;
  let value = data[offset] & 0x3f;
  for (let i = 1; i < size; i++) value = value * 256 + data[offset + i];
  return { value, next: offset + size };
}

/* ---------- keys ---------- */
async function hmac(key, data) {
  const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, data));
}

// One step of HKDF-Expand-Label is enough for up to 32 bytes.
async function expand(secret, label, length) {
  const name = new TextEncoder().encode('tls13 ' + label);
  return (await hmac(secret, Uint8Array.from([0, length, name.length, ...name, 0, 1]))).subarray(0, length);
}

export async function initialKeys(version, connectionId, side) {
  const { salt, prefix } = VERSIONS[version];
  const secret = await expand(await hmac(fromHex(salt), connectionId), `${side} in`, 32);
  const [key, iv, hp] = await Promise.all([
    expand(secret, `${prefix} key`, 16), expand(secret, `${prefix} iv`, 12), expand(secret, `${prefix} hp`, 16),
  ]);
  return {
    iv,
    key: await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']),
    hp: await crypto.subtle.importKey('raw', hp, 'AES-CBC', false, ['encrypt']),
  };
}

// WebCrypto has no AES-ECB. The first block of AES-CBC with an empty IV is the same.
const headerMask = async (hp, sample) =>
  new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, hp, sample));

/* ---------- packets ---------- */
// The Initial packets of a datagram. Several QUIC packets can share one.
export function findInitials(data) {
  const found = [];
  for (let offset = 0; offset + 7 < data.length && (data[offset] & 0xc0) === 0xc0;) {
    const version = u32(data, offset + 1);
    if (!VERSIONS[version]) break;
    const type = data[offset] >> 4 & 3;
    let at = offset + 5;
    const connectionId = data.subarray(at + 1, at + 1 + data[at]);
    at += 1 + data[at];
    at += 1 + data[at]; // the sender's connection id
    if (type === VERSIONS[version].initial) {
      const token = readNumber(data, at);
      if (!token) break;
      at = token.next + token.value;
    }
    const length = readNumber(data, at);
    if (!length || length.next + length.value > data.length) break;
    const end = length.next + length.value;
    if (type === VERSIONS[version].initial && connectionId.length <= 20) {
      found.push({ version, connectionId, numberAt: length.next - offset, data: data.subarray(offset, end) });
    }
    offset = end;
  }
  return found;
}

// Returns the readable content, or null if the key does not fit.
export async function openInitial({ data, numberAt }, { key, iv, hp }) {
  if (data.length < numberAt + 20) return null;
  const mask = await headerMask(hp, data.subarray(numberAt + 4, numberAt + 20));
  const size = ((data[0] ^ mask[0]) & 3) + 1; // the length of the packet number is protected too
  const header = data.slice(0, numberAt + size);
  header[0] ^= mask[0] & 0x0f;
  const nonce = Uint8Array.from(iv);
  for (let i = 0; i < size; i++) {
    header[numberAt + i] ^= mask[1 + i];
    nonce[12 - size + i] ^= header[numberAt + i];
  }
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: header }, key, data.subarray(numberAt + size)));
  } catch {
    return null;
  }
}

// Pieces of the handshake: { offset, data }.
export function cryptoFrames(content) {
  const pieces = [];
  for (let at = 0; at < content.length;) {
    const type = content[at++];
    if (type === 0 || type === 1) continue; // padding and ping
    if (type === 2 || type === 3) { // confirmation of what has arrived
      const numbers = [];
      for (let i = 0; i < 4 + (numbers[2] ?? 0) * 2 + (type === 3 && numbers.length > 3 ? 3 : 0); i++) {
        const number = readNumber(content, at);
        if (!number) return pieces;
        numbers.push(number.value);
        at = number.next;
      }
      continue;
    }
    if (type !== 6) break; // nothing else is allowed before the handshake
    const offset = readNumber(content, at);
    const length = offset && readNumber(content, offset.next);
    if (!length || length.next + length.value > content.length) break;
    pieces.push({ offset: offset.value, data: content.subarray(length.next, length.next + length.value) });
    at = length.next + length.value;
  }
  return pieces;
}

// Browsers mix up the pieces on purpose, so they are sorted before they are joined.
function joinHello(pieces) {
  const parts = [];
  let end = 0;
  for (const { offset, data } of [...pieces].sort((a, b) => a.offset - b.offset)) {
    if (offset > end || end > MAX_HELLO) break;
    if (offset + data.length <= end) continue;
    parts.push(data.subarray(end - offset));
    end = offset + data.length;
  }
  const hello = concat(parts);
  const isWhole = hello[0] === 1 && hello.length >= 4 + (hello[1] << 16 | hello[2] << 8 | hello[3]);
  return isWhole ? readHello(hello) : null;
}

// Takes the datagrams of the client. Returns what readHello returns, or null.
export async function readQuicHello(datagrams) {
  const initials = datagrams.slice(0, MAX_PACKETS).flatMap(findInitials);
  if (!initials.length) return null;
  const keys = new Map();
  const keysFor = async ({ version, connectionId }) => {
    const name = `${version} ${connectionId}`;
    if (!keys.has(name)) keys.set(name, await initialKeys(version, connectionId, 'client'));
    return keys.get(name);
  };
  const pieces = [];
  for (const initial of initials) {
    // Later packets carry another id, but they still use the key from the first one.
    const content = await openInitial(initial, await keysFor(initials[0])) ?? await openInitial(initial, await keysFor(initial));
    if (content) pieces.push(...cryptoFrames(content));
  }
  return joinHello(pieces);
}
