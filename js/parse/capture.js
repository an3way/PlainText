// Finds out the format of a file and reads its packets.
import { CaptureError } from './error.js';
import { isPcap, readPcap } from './pcap.js';
import { isPcapng, readPcapng } from './pcapng.js';

// Returns { format, packets, warning }. Throws CaptureError if nothing can be read.
export function readCapture(buffer) {
  const view = new DataView(buffer);
  if (view.byteLength === 0) throw new CaptureError('This file is empty.');
  if (view.byteLength >= 2 && view.getUint16(0) === 0x1f8b) {
    throw new CaptureError('This file is compressed (gzip). Unpack it first, then open the capture inside.');
  }

  let format;
  let read;
  if (isPcap(view)) [format, read] = ['pcap', readPcap];
  else if (isPcapng(view)) [format, read] = ['pcapng', readPcapng];
  else throw new CaptureError('This is not a network capture. Choose a .pcap or .pcapng file.');

  const packets = [];
  let warning = null;
  try {
    read(view, packets);
  } catch (err) {
    // Keep the packets before the damaged place, but say that some are missing.
    if (!(err instanceof CaptureError) || packets.length === 0) throw err;
    warning = `${err.message} Only the packets before that place were read.`;
  }
  return { format, packets, warning };
}

// The numbers shown right after a file is opened.
export function summarize({ format, packets, warning }) {
  let first = null;
  let last = null;
  const isEarlier = (a, b) => a.seconds - b.seconds || a.nanos - b.nanos;
  for (const p of packets) {
    if (p.seconds === null) continue;
    if (!first || isEarlier(p, first) < 0) first = p;
    if (!last || isEarlier(p, last) > 0) last = p;
  }
  return {
    format,
    warning,
    count: packets.length,
    startMs: first && first.seconds * 1000 + first.nanos / 1e6,
    duration: first && last.seconds - first.seconds + (last.nanos - first.nanos) / 1e9,
  };
}
