// Reads pcapng, the format Wireshark saves by default. The file is a chain of blocks:
// type (4 bytes), total length (4), content, total length again (4).
import { CaptureError, MAX_PACKET_SIZE } from './error.js';

const SECTION = 0x0a0d0d0a; // reads the same in both byte orders
const INTERFACE = 1;
const OLD_PACKET = 2;
const SIMPLE_PACKET = 3;
const PACKET = 6;

const BYTE_ORDER_MAGIC = 0x1a2b3c4d;

export const isPcapng = view => view.byteLength >= 4 && view.getUint32(0) === SECTION;

const damaged = () => new CaptureError('A block in the file is damaged.');

// Every section states its own byte order.
function readByteOrder(view, offset) {
  if (view.byteLength - offset < 28) throw new CaptureError('The file header is cut off.');
  for (const littleEndian of [true, false]) {
    if (view.getUint32(offset + 8, littleEndian) !== BYTE_ORDER_MAGIC) continue;
    if (view.getUint16(offset + 12, littleEndian) !== 1) throw new CaptureError('This version of the pcapng format is not supported.');
    return littleEndian;
  }
  throw damaged();
}

// A network card: what its packets look like and how its clock counts.
function readInterface(view, start, end, littleEndian) {
  if (end - start < 8) throw damaged();
  const card = {
    linkType: view.getUint16(start, littleEndian),
    snapLength: view.getUint32(start + 4, littleEndian),
    unitsPerSecond: 1000000n, // microseconds unless an option says otherwise
    offsetSeconds: 0n,
  };
  let offset = start + 8;
  while (end - offset >= 4) {
    const code = view.getUint16(offset, littleEndian);
    const length = view.getUint16(offset + 2, littleEndian);
    offset += 4;
    if (code === 0) break;
    if (length > end - offset) throw damaged();
    if (code === 9 && length === 1) { // if_tsresol: a power of 2 or of 10
      const value = view.getUint8(offset);
      card.unitsPerSecond = (value & 0x80 ? 2n : 10n) ** BigInt(value & 0x7f);
    }
    if (code === 14 && length === 8) card.offsetSeconds = view.getBigInt64(offset, littleEndian); // if_tsoffset
    offset += Math.ceil(length / 4) * 4;
  }
  return card;
}

function readTime(view, offset, littleEndian, card) {
  const high = BigInt(view.getUint32(offset, littleEndian));
  const low = BigInt(view.getUint32(offset + 4, littleEndian));
  const units = (high << 32n) | low;
  return {
    seconds: Number(units / card.unitsPerSecond + card.offsetSeconds),
    nanos: Number((units % card.unitsPerSecond) * 1000000000n / card.unitsPerSecond),
  };
}

// Adds packets to the array one by one, so those before a damaged place are kept.
export function readPcapng(view, packets) {
  const size = view.byteLength;
  let littleEndian = true;
  let cards = [];
  let offset = 0;

  while (offset < size) {
    if (size - offset < 12) throw new CaptureError('The file ends in the middle of a block.');
    const isSection = view.getUint32(offset) === SECTION;
    if (isSection) {
      littleEndian = readByteOrder(view, offset);
      cards = [];
    }
    const type = view.getUint32(offset, littleEndian);
    const total = view.getUint32(offset + 4, littleEndian);

    // The length comes from the file. A zero here would make the loop run forever.
    if (total < 12 || total % 4 !== 0) throw damaged();
    if (total > size - offset) throw new CaptureError('The file ends in the middle of a block.');
    if (view.getUint32(offset + total - 4, littleEndian) !== total) throw damaged();

    const start = offset + 8;
    const end = offset + total - 4;
    if (type === INTERFACE) cards.push(readInterface(view, start, end, littleEndian));
    if (type === PACKET || type === OLD_PACKET || type === SIMPLE_PACKET) {
      packets.push(readPacket(view, type, start, end, littleEndian, cards));
    }
    // All other blocks, such as comments and statistics, are skipped.
    offset += total;
  }
}

function readPacket(view, type, start, end, littleEndian, cards) {
  const headerSize = type === SIMPLE_PACKET ? 4 : 20;
  if (end - start < headerSize) throw damaged();
  const cardIndex = type === PACKET ? view.getUint32(start, littleEndian)
    : type === OLD_PACKET ? view.getUint16(start, littleEndian)
    : 0;
  const card = cards[cardIndex];
  if (!card) throw damaged();

  let time = { seconds: null, nanos: null }; // simple packets carry no time
  let length;
  let originalLength;
  if (type === SIMPLE_PACKET) {
    originalLength = view.getUint32(start, littleEndian);
    length = card.snapLength ? Math.min(originalLength, card.snapLength) : originalLength;
  } else {
    time = readTime(view, start + 4, littleEndian, card);
    length = view.getUint32(start + 12, littleEndian);
    originalLength = view.getUint32(start + 16, littleEndian);
  }
  const dataStart = start + headerSize;
  if (length > MAX_PACKET_SIZE) throw new CaptureError('A packet has an impossible length.');
  if (length > end - dataStart) throw damaged();
  return {
    ...time,
    linkType: card.linkType,
    originalLength,
    data: new Uint8Array(view.buffer, view.byteOffset + dataStart, length),
  };
}
