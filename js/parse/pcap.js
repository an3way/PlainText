// Reads the classic pcap format: one 24-byte file header, then
// a 16-byte header and the bytes of each packet.
import { CaptureError, MAX_PACKET_SIZE } from './error.js';

const FILE_HEADER = 24;
const PACKET_HEADER = 16;

// The magic number tells the byte order and the unit of the time fraction.
const MAGIC = {
  0xa1b2c3d4: 1000, // microseconds, 1000 ns each
  0xa1b23c4d: 1,    // nanoseconds
};

function detect(view) {
  if (view.byteLength < 4) return null;
  for (const littleEndian of [true, false]) {
    const nanosPerUnit = MAGIC[view.getUint32(0, littleEndian)];
    if (nanosPerUnit) return { littleEndian, nanosPerUnit };
  }
  return null;
}

export const isPcap = view => detect(view) !== null;

// Adds packets to the array one by one, so those before a damaged place are kept.
export function readPcap(view, packets) {
  const { littleEndian, nanosPerUnit } = detect(view);
  const size = view.byteLength;
  if (size < FILE_HEADER) throw new CaptureError('The file header is cut off.');
  if (view.getUint16(4, littleEndian) !== 2) throw new CaptureError('This version of the pcap format is not supported.');
  const linkType = view.getUint32(20, littleEndian) & 0xffff; // the upper bits hold other flags

  let offset = FILE_HEADER;
  while (offset < size) {
    if (size - offset < PACKET_HEADER) throw new CaptureError('The file ends in the middle of a packet.');
    const seconds = view.getUint32(offset, littleEndian);
    const nanos = view.getUint32(offset + 4, littleEndian) * nanosPerUnit;
    const length = view.getUint32(offset + 8, littleEndian);
    const originalLength = view.getUint32(offset + 12, littleEndian);
    offset += PACKET_HEADER;

    // The length comes from the file, so check it before using it.
    if (length > MAX_PACKET_SIZE) throw new CaptureError('A packet has an impossible length.');
    if (length > size - offset) throw new CaptureError('The file ends in the middle of a packet.');

    packets.push({
      seconds: seconds + Math.floor(nanos / 1e9),
      nanos: nanos % 1e9,
      linkType,
      originalLength, // can be longer than data if the capture kept only the start
      data: new Uint8Array(view.buffer, view.byteOffset + offset, length),
    });
    offset += length;
  }
}
