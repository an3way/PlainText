// NetBIOS names: the old way in which Windows computers tell their names. Built like DNS.

const HEADER = 12;
const NAME = 34; // length, 32 letters, end
const NB = 32; // record type: a name and its address
const GROUP = 0x80;
const COMPUTER = [0x00, 0x20]; // the last byte of a name says what it is for

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];

// Every half byte is written as a letter from A to P.
function readName(data, offset) {
  if (data[offset] !== 32 || offset + NAME > data.length) return null;
  const bytes = [];
  for (let i = offset + 1; i < offset + 33; i += 2) {
    const high = data[i] - 65;
    const low = data[i + 1] - 65;
    if (high < 0 || high > 15 || low < 0 || low > 15) return null;
    bytes.push(high << 4 | low);
  }
  return COMPUTER.includes(bytes[15]) ? String.fromCharCode(...bytes.slice(0, 15)).trimEnd() : null;
}

// Returns { name, address } if a computer says its own name, otherwise null.
export function readNetbios(data) {
  if (data.length < HEADER) return null;
  let offset = HEADER;
  if (u16(data, 4) === 1) offset += NAME + 4; // the question
  const isPointer = data[offset] === 0xc0 && data[offset + 1] === HEADER; // "the same name as in the question"
  const name = readName(data, isPointer ? HEADER : offset);
  offset += isPointer ? 2 : NAME;
  // Reading past the end gives 0 or undefined here, and then the checks fail.
  if (!name || u16(data, offset) !== NB || u16(data, offset + 8) < 6 || offset + 16 > data.length) return null;
  if (data[offset + 10] & GROUP) return null;
  return { name, address: data.subarray(offset + 12, offset + 16).join('.') };
}
