// HTTP without encryption: everything in it can be read on the way.
import { cleanHost } from './tls.js';

const HEAD_SIZE = 4096; // the start of the message is enough here

// Returns { method, path, host } for a request, { status, contentType } for an answer, or null.
export function readHttp(data) {
  // All methods and "HTTP" start with a capital letter, so most packets are ruled out here.
  if (data.length < 12 || data[0] < 65 || data[0] > 90) return null;
  const text = String.fromCharCode(...data.subarray(0, HEAD_SIZE));
  const answer = /^HTTP\/1\.[01] (\d{3})/.exec(text);
  if (answer) {
    const type = /\r\ncontent-type:[ \t]*([^\s;]+)/i.exec(text);
    return { status: Number(answer[1]), contentType: type && type[1] };
  }
  const request = /^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) (\S+) HTTP\/1\.[01]\r\n/.exec(text);
  if (!request) return null;
  const host = /\r\nhost:[ \t]*([^\s:]+)/i.exec(text);
  return { method: request[1], path: request[2], host: host && cleanHost(host[1]) };
}
