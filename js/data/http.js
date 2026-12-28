// Takes a whole HTTP conversation apart into messages with headers and content.
import { concat } from '../parse/handshake.js';
import { latin1 } from '../parse/stream.js';

const MAX_HEAD = 64 * 1024;
const MAX_MESSAGES = 2000;
const METHODS = /^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) (\S+) HTTP\/1\.[01]$/;
const STATUS = /^HTTP\/1\.[01] (\d{3})/;

function lineEnd(data, from, max) {
  const end = Math.min(data.length - 1, from + max);
  for (let i = from; i < end; i++) if (data[i] === 13 && data[i + 1] === 10) return i;
  return -1;
}

function readHead(data, start) {
  const lines = [];
  for (let at = start; ;) {
    const end = lineEnd(data, at, MAX_HEAD);
    if (end < 0 || end - start > MAX_HEAD) return null;
    if (end === at) return { lines, next: at + 2 };
    lines.push(latin1(data.subarray(at, end)));
    at = end + 2;
  }
}

// Content of unknown length comes in pieces, each with its size in front.
function readChunks(data, start) {
  const parts = [];
  for (let at = start; ;) {
    const end = lineEnd(data, at, 1024);
    const size = end < 0 ? NaN : parseInt(latin1(data.subarray(at, end)), 16);
    if (!(size >= 0)) return { body: concat(parts), next: data.length, complete: false };
    at = end + 2;
    if (size === 0) {
      const rest = readHead(data, at); // sometimes more headers follow
      return { body: concat(parts), next: rest?.next ?? data.length, complete: true };
    }
    if (at + size > data.length) return { body: concat([...parts, data.subarray(at)]), next: data.length, complete: false };
    parts.push(data.subarray(at, at + size));
    at += size + 2;
  }
}

const header = (headers, name) => headers.find(([key]) => key.toLowerCase() === name)?.[1];
export { header as findHeader };

// methods: for answers, the methods of the requests in the same order. ended: the sender closed the connection.
export function readMessages(data, { methods = null, ended = false } = {}) {
  const messages = [];
  let answers = 0;
  for (let start = 0; start < data.length && messages.length < MAX_MESSAGES;) {
    const head = readHead(data, start);
    if (!head?.lines.length) break;
    const [first, ...rest] = head.lines;
    const request = METHODS.exec(first);
    const status = Number(STATUS.exec(first)?.[1]);
    if (!request && !status) break;
    const headers = rest.map(line => /^([^:\s]+):[ \t]*(.*?)[ \t]*$/.exec(line)).filter(Boolean).map(m => [m[1], m[2]]);
    const isInterim = status >= 100 && status < 200; // the real answer follows
    const method = isInterim ? null : methods?.[answers];
    if (status && !isInterim) answers++;
    const length = header(headers, 'content-length');
    let content;
    if (isInterim || status === 204 || status === 304 || method === 'HEAD') content = { body: new Uint8Array(0), next: head.next, complete: true };
    else if (/chunked/i.test(header(headers, 'transfer-encoding') ?? '')) content = readChunks(data, head.next);
    else if (/^\d{1,15}$/.test(length ?? '')) {
      const end = head.next + Number(length);
      content = { body: data.subarray(head.next, end), next: Math.min(end, data.length), complete: end <= data.length };
    } else if (request) content = { body: new Uint8Array(0), next: head.next, complete: true };
    else content = { body: data.subarray(head.next), next: data.length, complete: ended };
    messages.push({
      start, headers, ...request ? { method: request[1], target: request[2] } : { status },
      body: content.body, complete: content.complete,
    });
    if (status === 101) break; // another protocol from here on
    start = content.next;
  }
  return messages;
}
