// The Data view: what was transferred, when, between whom, and whether it was encrypted.
import { bodyFields } from '../detect/passwords.js';
import { isHttp2, readHttp2 } from '../decrypt/http2.js';
import { cleanName } from '../names.js';
import { formatBytes } from '../format.js';
import { readMqtt } from '../parse/mqtt.js';
import { callToWav, findCalls } from './calls.js';
import { printedDocuments } from './printer.js';
import { joinBytes, latin1 } from '../parse/stream.js';
import { fileName, IMAGES, nameFromHeader, sha256, typeByContent, typeWarning } from './files.js';
import { findHeader, readMessages } from './http.js';
import { hideSecrets, isSecretHeader, isSecretName } from './secrets.js';
import { unpack } from './unpack.js';

const MAX_ROWS = 5000;
const MAX_STREAM = 64 * 1024 * 1024;
const MAX_FILES = 256 * 1024 * 1024; // all files together
const MAX_TEXT = 20000;
const MAX_TALK = 200000;
const MAX_VALUE = 2000;

const sizeOf = list => list.reduce((sum, p) => sum + p.length, 0);
const cut = text => text.length > MAX_VALUE ? text.slice(0, MAX_VALUE) + '…' : text;
const field = (name, value, isSecret = isSecretName) => [cut(name), isSecret(name) ? { secret: cut(value) } : cut(value)];

// Both directions of a connection. After decryption the readable data is already there.
export function streamsOf(c, max = MAX_STREAM) {
  if (c.plain) return c.plain;
  return { client: joinBytes(c.list.filter(p => p.fromClient), max), server: joinBytes(c.list.filter(p => !p.fromClient), max) };
}

export const encryptionOf = c =>
  c.plain ? 'Decrypted with your keys' : c.tls ? c.server.tls?.version ?? 'TLS' : c.quic ? 'QUIC (TLS 1.3)' : 'None';

function readText(data) {
  const text = new TextDecoder().decode(data.subarray(0, MAX_TEXT * 4));
  const strange = text.slice(0, 2000).replace(/[^\u0000-\u0008\u000e-\u001f\ufffd]/g, '').length;
  return strange > Math.min(text.length, 2000) * 0.05 ? null : text;
}

function* multipart(headers, body) {
  const boundary = /boundary="?([^";]{1,200})"?/i.exec(findHeader(headers, 'content-type') ?? '')?.[1];
  if (!boundary) return;
  const text = latin1(body); // one character per byte, so places in the text are places in the data
  const line = `--${boundary}`;
  for (let at = text.indexOf(line), count = 0; at >= 0 && count < 1000; count++) {
    const start = at + line.length + 2;
    const next = text.indexOf(`\r\n${line}`, start - 2);
    const headEnd = text.indexOf('\r\n\r\n', start);
    if (next < 0 || headEnd < 0) return;
    if (headEnd < next) {
      const head = text.slice(start, headEnd);
      yield {
        name: /[;\s]name="([^"]*)"/i.exec(head)?.[1] ?? '', file: nameFromHeader(head),
        type: /content-type:[ \t]*([^\r\n]+)/i.exec(head)?.[1] ?? null, data: body.subarray(headEnd + 4, next),
      };
    }
    at = next + 2;
  }
}

// Requests with their answers: [{ request, answer }].
export function conversationOf(c) {
  const { client, server } = streamsOf(c);
  if (isHttp2(client.data)) return readHttp2(client.data, server.data);
  const requests = readMessages(client.data);
  if (!requests.length) return [];
  const ended = c.list.some(p => p.fin && !p.fromClient);
  const answers = readMessages(server.data, { methods: requests.map(r => r.method), ended }).filter(a => a.status >= 200 || a.status === 101);
  return requests.map((request, i) => ({ request, answer: answers[i] }));
}

// Returns { rows, files, sounds }. Files and sounds stay in the worker until the page asks for one.
export async function buildData(connections, packets, place) {
  const rows = [];
  const files = [];
  let stored = 0;

  async function addFile(data, name, claimed, source) {
    if (!data.length || stored + data.length > MAX_FILES) return null;
    stored += data.length;
    const type = typeByContent(data);
    files.push(data);
    return {
      id: files.length - 1, name: fileName(name), type: type ?? cleanName(claimed?.split(';')[0]) ?? 'unknown', size: data.length,
      sha256: await sha256(data), warning: typeWarning(claimed, data), isImage: IMAGES.includes(type), source,
    };
  }

  async function addHttp(c, id) {
    const { client, server } = streamsOf(c);
    const conversation = conversationOf(c);
    if (!conversation.length) return false;
    for (const { request, answer } of conversation) {
      if (rows.length >= MAX_ROWS) break;
      const [path, query = ''] = request.target.split(/\?(.*)/s);
      const fields = [...new URLSearchParams(query)].map(([name, value]) => field(name, value));
      const sent = [];
      const type = findHeader(request.headers, 'content-type') ?? '';
      if (/multipart\/form-data/i.test(type)) {
        for (const part of multipart(request.headers, request.body)) {
          if (part.file === null) fields.push(field(part.name, new TextDecoder().decode(part.data)));
          else sent.push(await addFile(part.data, part.file, part.type, 'Sent'));
        }
      } else {
        const found = bodyFields(`\r\ncontent-type: ${type}`, latin1(request.body.subarray(0, MAX_TEXT)));
        fields.push(...found.map(([name, value]) => field(name, value)));
        if (!found.length && request.body.length) sent.push(await addFile(request.body, path, type, 'Sent'));
      }
      const base = { connection: id, encryption: encryptionOf(c), what: '' };
      const packet = client.packetAt(request.start);
      rows.push({
        ...base, ...place(packet), what: `${request.method} ${cut(path)}`, size: request.body.length, isRequest: true,
        headers: request.headers.map(([name, value]) => field(name, value, isSecretHeader)), fields, files: sent.filter(Boolean),
        note: request.complete ? null : 'A part of this message is missing in the recording.',
      });

      if (!answer) continue;
      const { data, note } = await unpack(answer.body, findHeader(answer.headers, 'content-encoding'));
      const answerType = findHeader(answer.headers, 'content-type');
      const name = nameFromHeader(findHeader(answer.headers, 'content-disposition')) ?? path;
      const file = await addFile(data, name === '/' ? 'index.html' : name, answerType, 'Received');
      const text = file && !typeByContent(data) ? readText(data) : null;
      rows.push({
        ...base, ...place(server.packetAt(answer.start)), what: `Answer ${answer.status}${answerType ? `, ${cleanName(answerType.split(';')[0])}` : ''}`, size: answer.body.length,
        headers: answer.headers.map(([key, value]) => field(key, value, isSecretHeader)), fields: [], files: file ? [file] : [],
        text: text && hideSecrets(text.slice(0, MAX_TEXT)),
        note: [answer.complete ? null : 'A part of this message is missing in the recording, so the file is not whole.', note].filter(Boolean).join(' ') || null,
      });
    }
    return true;
  }

  // Lamps, sensors and switches.
  function addMqtt(c, id) {
    const { client, server } = streamsOf(c);
    const sent = readMqtt(client.data);
    if (sent[0]?.type !== 'connect') return false;
    for (const [stream, messages] of [[client, sent], [server, readMqtt(server.data, sent[0].version)]]) {
      for (const m of messages) {
        if (rows.length >= MAX_ROWS) return true;
        const topic = cut(m.topic ?? '');
        const value = m.content && (readText(m.content) ?? formatBytes(m.content.length));
        // By custom, a topic that ends like this carries an order and not a report.
        const isOrder = /(^|\/)(set|cmnd|command)(\/|$)/i.test(topic);
        rows.push({
          connection: id, ...place(stream.packetAt(m.start)), size: m.content?.length ?? 0, encryption: encryptionOf(c), headers: [], files: [], note: null,
          what: m.type === 'connect' ? `Smart home: ${cut(m.id || 'a device')} signs in`
            : m.type === 'subscribe' ? `Smart home: wants to hear about ${topic}` : `Smart home: ${isOrder ? 'order to' : 'news from'} ${topic}`,
          fields: m.type === 'connect' ? [...m.user ? [['user', cut(m.user)]] : [], ...m.password ? [['password', { secret: cut(m.password) }]] : []] : [],
          text: value === undefined ? null : hideSecrets(value.slice(0, MAX_TEXT)),
        });
      }
    }
    return true;
  }

  async function addPrinted(c, id) {
    const { client } = streamsOf(c);
    for (const { start, data } of printedDocuments(client.data)) {
      const file = await addFile(data, `printed-${files.length + 1}${{ 'application/pdf': '.pdf', 'application/postscript': '.ps' }[typeByContent(data)] ?? '.bin'}`, null, 'Printed');
      rows.push({
        connection: id, ...place(client.packetAt(start)), what: 'Document sent to a printer', size: data.length, encryption: encryptionOf(c), headers: [], fields: [], files: file ? [file] : [],
        note: 'We don’t open documents here, because they can contain harmful code. Save it only if you trust it.',
      });
    }
    return true;
  }

  const calls = findCalls(packets);
  const sounds = [];
  for (const call of calls) {
    const sound = call.canPlay ? callToWav(call) : null;
    if (sound) sounds.push(sound);
    const length = call.duration === null ? 'not answered' : `${Math.round(call.duration)} s`;
    rows.push({
      connection: connections.indexOf(call.packet.connection), ...place(call.packet), what: `Phone call, ${call.from ?? 'unknown'} to ${call.to ?? 'unknown'}, ${length}`,
      size: call.voices.flat().reduce((sum, part) => sum + part.data.length, 0), encryption: call.isEncrypted ? 'SRTP' : 'None', headers: [], fields: [], files: [],
      sound: sound ? sounds.length - 1 : null,
      note: call.isEncrypted ? 'The voice is encrypted (SRTP). It can’t be heard without the keys.'
        : sound ? 'The voice is not encrypted. Everybody on the way could listen. Recording other people’s calls is illegal in many countries.'
        : call.voices.length ? 'The voice uses a format that this site cannot play.' : 'There is no voice in this recording.',
    });
  }

  for (const [id, c] of connections.entries()) {
    if (rows.length >= MAX_ROWS) break;
    const size = c.list.reduce((sum, p) => sum + p.size, 0);
    if (!size || c.list.some(p => p.dns)) continue;
    if ((c.http || c.plain) && await addHttp(c, id)) continue;
    if (c.protocol === 'TCP' && c.server.port === 1883 && addMqtt(c, id)) continue;
    if (c.protocol === 'TCP' && c.server.port === 9100 && c.list.some(p => p.fromClient && p.size) && await addPrinted(c, id)) continue;
    const up = sizeOf(c.list.filter(p => p.fromClient));
    const isEncrypted = !c.plain && (c.tls || c.quic);
    rows.push({
      connection: id, ...place(c.list[0]), size, up, down: sizeOf(c.list) - up, encryption: encryptionOf(c),
      what: isEncrypted ? 'Encrypted connection' : `${c.protocol} data, port ${c.server.port}`, headers: [], fields: [], files: [],
      note: isEncrypted ? 'Encrypted. Can’t be read without the keys.' : null,
    });
  }
  rows.sort((a, b) => a.time - b.time);
  return { rows, files, sounds };
}

/* ---------- follow stream ---------- */
// The whole conversation in order: [{ fromClient, time, parts }].
export function followStream(c, place) {
  const { client, server } = streamsOf(c, MAX_TALK * 4);
  const pieces = [];
  if (c.protocol === 'UDP') for (const p of c.list) pieces.push({ fromClient: p.fromClient, packet: p, data: p.payload });
  else {
    for (const [fromClient, stream] of [[true, client], [false, server]]) {
      let last = null;
      for (let at = 0; at < stream.data.length;) {
        const packet = stream.packetAt(at);
        let end = Math.min(stream.data.length, at + 1);
        while (end < stream.data.length && stream.packetAt(end) === packet) end += Math.min(64, stream.data.length - end);
        while (end > at + 1 && stream.packetAt(end - 1) !== packet) end--;
        last = { fromClient, packet, data: stream.data.subarray(at, end) };
        pieces.push(last);
        at = end;
      }
    }
  }
  const order = new Map(c.list.map((p, i) => [p, i]));
  pieces.sort((a, b) => order.get(a.packet) - order.get(b.packet));
  const talk = [];
  let total = 0;
  for (const { fromClient, packet, data } of pieces) {
    if ((total += data.length) > MAX_TALK) break;
    const previous = talk.at(-1);
    if (previous?.fromClient === fromClient) previous.data.push(data);
    else talk.push({ fromClient, ...place(packet), data: [data] });
  }
  return {
    isCut: total > MAX_TALK,
    talk: talk.map(({ data, ...rest }) => {
      const text = data.map(latin1).join('');
      const readable = new TextDecoder().decode(Uint8Array.from(text, ch => ch.charCodeAt(0))).replace(/[^\P{C}\r\n\t]/gu, '.');
      // Telnet sends a password letter by letter, so everything that was typed stays hidden.
      return { ...rest, parts: c.server.port === 23 && rest.fromClient ? [{ secret: readable }] : hideSecrets(readable) };
    }),
  };
}
