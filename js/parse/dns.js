// DNS: questions such as "Where is example.com?" and the answers.
import { ipv6Address } from './ip.js';

const HEADER = 12;
const MAX_NAME_LENGTH = 255; // from the DNS standard
const MAX_JUMPS = 64;

const TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS' };
const typeName = type => TYPES[type] ?? String(type);

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];
const decoder = new TextDecoder();

// A name is a row of labels, each with its length in front. To save space it can
// jump to an earlier place in the message, so a hostile message could jump in circles.
function readName(data, offset) {
  const labels = [];
  let length = 0;
  let jumps = 0;
  let next = null; // where reading goes on after the name
  while (offset < data.length) {
    const size = data[offset];
    if (size === 0) return { name: labels.join('.'), next: next ?? offset + 1 };
    if (size >= 0xc0) {
      if (offset + 1 >= data.length) return null;
      const target = u16(data, offset) & 0x3fff;
      next ??= offset + 2;
      if (target >= offset || ++jumps > MAX_JUMPS) return null;
      offset = target;
      continue;
    }
    if (size > 63 || offset + 1 + size > data.length) return null;
    length += size + 1;
    if (length > MAX_NAME_LENGTH) return null;
    labels.push(decoder.decode(data.subarray(offset + 1, offset + 1 + size)));
    offset += size + 1;
  }
  return null;
}

// A text record holds several texts, each with its length in front.
function readTexts(data) {
  const texts = [];
  for (let offset = 0; offset < data.length; offset += 1 + data[offset]) {
    texts.push(decoder.decode(data.subarray(offset + 1, offset + 1 + data[offset])));
  }
  return texts;
}

function readValue(data, type, offset, length) {
  if (type === 1 && length === 4) return data.subarray(offset, offset + 4).join('.');
  if (type === 28 && length === 16) return ipv6Address(data, offset);
  if (type === 2 || type === 5 || type === 12) return readName(data, offset)?.name ?? null;
  if (type === 33 && length > 6) return readName(data, offset + 6)?.name ?? null; // after priority, weight and port
  if (type === 16) return readTexts(data.subarray(offset, offset + length));
  return null;
}

// Returns { response, failed, questions, answers, additional } or null if this is not a readable DNS message.
export function readDns(data) {
  if (data.length < HEADER) return null;
  const message = {
    response: (data[2] & 0x80) !== 0,
    failed: (data[3] & 0x0f) !== 0, // for example, the name does not exist
    questions: [],
    answers: [],
    additional: [], // extra records the server adds, often the addresses
  };
  let offset = HEADER;
  // The counts come from the packet. Every entry must fit into the data, so a false count stops the loop early.
  for (let i = u16(data, 4); i > 0; i--) {
    const question = readName(data, offset);
    if (!question || question.next + 4 > data.length) return null;
    message.questions.push({ name: question.name, type: typeName(u16(data, question.next)) });
    offset = question.next + 4;
  }
  const authority = []; // which servers are responsible, not needed here
  for (const [countAt, records] of [[6, message.answers], [8, authority], [10, message.additional]]) {
    for (let i = u16(data, countAt); i > 0; i--) {
      const record = readName(data, offset);
      if (!record || record.next + 10 > data.length) return message; // cut off, keep what was read
      const type = u16(data, record.next);
      const length = u16(data, record.next + 8);
      offset = record.next + 10;
      if (offset + length > data.length) return message;
      records.push({ name: record.name, type: typeName(type), value: readValue(data, type, offset, length) });
      offset += length;
    }
  }
  return message;
}
