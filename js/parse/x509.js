// Certificates: the passport of a site. In TLS 1.2 they are sent readable.
// They are written in DER: every value is a type, a length and the content.
import { cleanHost } from './tls.js';

const SEQUENCE = 0x30;
const VERSION = 0xa0;
const EXTENSIONS = 0xa3;
const COMMON_NAME = '550403';
const ALTERNATIVE_NAMES = '551d11';
const DNS_NAME = 0x82;
const MAX_NAMES = 100;

const hex = data => Array.from(data, b => b.toString(16).padStart(2, '0')).join('');
const text = data => String.fromCharCode(...data.subarray(0, 256));

// Reads one value. Returns { type, content, next } or null if it does not fit into the data.
function read(data, offset = 0) {
  let length = data[offset + 1];
  let start = offset + 2;
  if (length === undefined) return null;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) return null;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + data[start++];
  }
  if (!(start + length <= data.length)) return null;
  return { type: data[offset], content: data.subarray(start, start + length), next: start + length };
}

function* values(data) {
  for (let offset = 0; offset < data.length;) {
    const value = read(data, offset);
    if (!value) return;
    yield value;
    offset = value.next;
  }
}

// "251231235959Z" or "20501231235959Z" as seconds since 1970.
function readTime({ type, content }) {
  const match = /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text(content));
  if (!match || (type === 0x17) !== (match[1].length === 2)) return null;
  const short = Number(match[1]);
  const year = type === 0x17 ? (short < 50 ? 2000 : 1900) + short : short;
  return Date.UTC(year, match[2] - 1, match[3], match[4], match[5], match[6]) / 1000;
}

function commonName(name) {
  for (const set of values(name)) {
    for (const pair of values(set.content)) {
      const [id, value] = values(pair.content);
      if (id && value && hex(id.content) === COMMON_NAME) return text(value.content);
    }
  }
  return null;
}

const cleanSite = name => name?.startsWith('*.') ? cleanHost(name.slice(2)) && name.toLowerCase() : cleanHost(name ?? '');

// Returns { names, issuer, notBefore, notAfter } or null.
export function readCertificate(data) {
  const outer = read(data);
  const body = outer?.type === SEQUENCE ? read(outer.content) : null;
  if (body?.type !== SEQUENCE) return null;
  const parts = [...values(body.content)];
  if (parts[0]?.type === VERSION) parts.shift();
  const [, , issuer, validity, subject, , ...rest] = parts;
  if (!validity || !subject) return null;
  const [from, to] = values(validity.content);
  if (!from || !to) return null;

  const names = [];
  const extensions = rest.find(part => part.type === EXTENSIONS);
  for (const extension of extensions ? values(read(extensions.content)?.content ?? new Uint8Array(0)) : []) {
    const fields = [...values(extension.content)];
    if (!fields.length || hex(fields[0].content) !== ALTERNATIVE_NAMES) continue;
    const list = read(fields.at(-1).content);
    for (const { type, content } of list ? values(list.content) : []) {
      const name = type === DNS_NAME && names.length < MAX_NAMES && cleanSite(text(content));
      if (name) names.push(name);
    }
  }
  const own = cleanSite(commonName(subject.content));
  if (own && !names.includes(own)) names.unshift(own);
  return { names, issuer: commonName(issuer.content), notBefore: readTime(from), notAfter: readTime(to) };
}
