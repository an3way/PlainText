// HPACK (RFC 7541): how HTTP/2 packs its headers. Both sides remember earlier headers
// in a table, and a number is enough to send one again.
import { CODE_LENGTHS, STATIC_TABLE } from './hpack-tables.js';
import { latin1 } from '../parse/stream.js';

const MAX_TABLE = 65536;
const MAX_HEADERS = 1000;
const END = 256;

// Shorter codes come first, and codes of the same length count up.
const CODES = new Map(); // "length:code" → byte
{
  const order = CODE_LENGTHS.map((length, byte) => ({ length, byte })).sort((a, b) => a.length - b.length || a.byte - b.byte);
  let code = 0;
  let previous = 0;
  for (const { length, byte } of order) {
    code *= 2 ** (length - previous);
    previous = length;
    CODES.set(length * 2 ** 32 + code++, byte);
  }
}

function unpackHuffman(data) {
  const out = [];
  let code = 0;
  let length = 0;
  for (const byte of data) {
    for (let bit = 7; bit >= 0; bit--) {
      code = code * 2 + (byte >> bit & 1);
      if (++length > 30) return null;
      const found = CODES.get(length * 2 ** 32 + code);
      if (found === undefined) continue;
      if (found === END) return null;
      out.push(found);
      code = length = 0;
    }
  }
  return Uint8Array.from(out);
}

export function createHeaderReader() {
  const table = []; // the newest entry comes first
  let size = 0;
  let limit = 4096;
  const entrySize = ([name, value]) => name.length + value.length + 32;
  const shrink = () => {
    while (size > limit) size -= entrySize(table.pop());
  };
  const entryAt = index => index <= STATIC_TABLE.length ? STATIC_TABLE[index - 1] : table[index - STATIC_TABLE.length - 1];

  // Returns the headers of one block, or null if it is damaged. Then the table is of no use any more.
  return data => {
    let at = 0;
    const number = bits => {
      const max = 2 ** bits - 1;
      let value = data[at++] & max;
      if (value < max) return value;
      for (let factor = 1; ; factor *= 128) {
        const byte = data[at++];
        if (byte === undefined || factor > 2 ** 28) return NaN;
        value += (byte & 127) * factor;
        if (byte < 128) return value;
      }
    };
    const string = () => {
      const isPacked = data[at] & 128;
      const length = number(7);
      if (!(at + length <= data.length)) return null;
      const raw = data.subarray(at, at += length);
      const opened = isPacked ? unpackHuffman(raw) : raw;
      return opened && latin1(opened);
    };
    const headers = [];
    while (at < data.length && headers.length < MAX_HEADERS) {
      const first = data[at];
      if (first & 128) {
        const entry = entryAt(number(7));
        if (!entry) return null;
        headers.push([...entry]);
      } else if ((first & 0xe0) === 0x20) {
        const wanted = number(5);
        if (!(wanted <= MAX_TABLE)) return null;
        limit = wanted;
        shrink();
      } else {
        const isKept = first & 64;
        const index = number(isKept ? 6 : 4);
        const name = index ? entryAt(index)?.[0] : string();
        const value = string();
        if (typeof name !== 'string' || value === null) return null;
        headers.push([name, value]);
        if (isKept) {
          table.unshift([name, value]);
          size += entrySize([name, value]);
          shrink();
        }
      }
    }
    return headers;
  };
}
