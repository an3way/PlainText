// HTTP/2: many requests share one connection, cut into frames. Only visible after decryption.
import { concat } from '../parse/handshake.js';
import { latin1 } from '../parse/stream.js';
import { createHeaderReader } from './hpack.js';

const PREFACE = 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n';
const DATA = 0;
const HEADERS = 1;
const RESET = 3;
const PUSH = 5;
const CONTINUATION = 9;
const END_STREAM = 1;
const END_HEADERS = 4;
const PADDED = 8;
const PRIORITY = 32;
const MAX_STREAMS = 5000;

export const isHttp2 = data => latin1(data.subarray(0, PREFACE.length)) === PREFACE;

// Returns a Map: number of the stream → message in the same form as in data/http.js.
function readFrames(data, start) {
  const readHeaders = createHeaderReader();
  const streams = new Map();
  let block = null; // headers can continue in the next frame
  for (let at = start; at + 9 <= data.length;) {
    const length = data[at] << 16 | data[at + 1] << 8 | data[at + 2];
    const [type, flags] = [data[at + 3], data[at + 4]];
    const id = (data[at + 5] & 127) * 2 ** 24 + (data[at + 6] << 16 | data[at + 7] << 8 | data[at + 8]);
    const end = at + 9 + length;
    if (end > data.length) break;
    let content = data.subarray(at + 9, end);
    if ((type === DATA || type === HEADERS || type === PUSH) && flags & PADDED) content = content.subarray(1, Math.max(1, content.length - content[0]));
    if (type === HEADERS && flags & PRIORITY) content = content.subarray(5);
    if (type === PUSH) content = content.subarray(4);

    if (type === HEADERS || type === PUSH) block = { id, start: at, parts: [content], ends: flags & END_STREAM, isPush: type === PUSH };
    else if (type === CONTINUATION && block) block.parts.push(content);
    if ((type === HEADERS || type === PUSH || type === CONTINUATION) && flags & END_HEADERS && block) {
      const headers = readHeaders(concat(block.parts));
      if (!headers) break; // everything after this would be wrong
      const status = Number(headers.find(([name]) => name === ':status')?.[1]);
      const isInterim = status >= 100 && status < 200;
      if (!block.isPush && !isInterim && streams.size < MAX_STREAMS) {
        // A second block for the same stream holds trailers.
        if (!streams.has(block.id)) streams.set(block.id, { start: block.start, headers, parts: [], complete: false });
        if (block.ends) streams.get(block.id).complete = true;
      }
      block = null;
    }
    const stream = streams.get(id);
    if (type === DATA && stream) {
      stream.parts.push(content);
      if (flags & END_STREAM) stream.complete = true;
    }
    if (type === RESET && stream) stream.wasReset = true;
    at = end;
  }
  for (const stream of streams.values()) {
    const value = name => stream.headers.find(([key]) => key === name)?.[1];
    stream.body = concat(stream.parts);
    delete stream.parts;
    if (value(':method')) Object.assign(stream, { method: value(':method'), target: value(':path') ?? '/', host: value(':authority') });
    else stream.status = Number(value(':status')) || 0;
  }
  return streams;
}

// Returns [{ request, answer }].
export function readHttp2(client, server) {
  const requests = readFrames(client, PREFACE.length);
  const answers = readFrames(server, 0);
  return [...requests].filter(([, message]) => message.method).map(([id, request]) => ({ request, answer: answers.get(id) }));
}
