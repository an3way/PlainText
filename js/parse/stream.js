// Puts the data of a TCP connection back in order. A login form can be split over several packets.

const MAX_STREAM = 1024 * 1024; // enough for logins, and a big upload cannot fill the memory

// One character per byte, so positions in the text are positions in the data.
export function latin1(data) {
  let text = '';
  for (let i = 0; i < data.length; i += 4096) text += String.fromCharCode(...data.subarray(i, i + 4096));
  return text;
}

// The same for bytes: the first piece without holes, as { data, packetAt }.
export function joinBytes(packets, max = MAX_STREAM) {
  const segments = packets.filter(p => p.payload.length > 0);
  if (!segments.length) return { data: new Uint8Array(0), packetAt: () => null };
  const first = segments.reduce((min, p) => ((p.seq - min) | 0) < 0 ? p.seq : min, segments[0].seq);
  const sorted = segments.map(packet => ({ packet, start: (packet.seq - first) | 0 })).sort((a, b) => a.start - b.start);
  const parts = [];
  let end = 0;
  for (const { packet, start } of sorted) {
    if (start > end || end >= max) break;
    const data = packet.payload.subarray(end - start);
    if (data.length === 0) continue;
    parts.push({ offset: end, packet, data });
    end += data.length;
  }
  const data = new Uint8Array(end);
  for (const part of parts) data.set(part.data, part.offset);
  return {
    data,
    packetAt(offset) { // halving the range is much faster than looking at every part
      let low = 0;
      let high = parts.length - 1;
      while (low < high) {
        const middle = (low + high + 1) >> 1;
        if (parts[middle].offset <= offset) low = middle;
        else high = middle - 1;
      }
      return parts[low]?.packet ?? null;
    },
  };
}

// Takes the packets of one direction. Returns pieces without holes: { text, packetAt }.
export function joinStream(packets) {
  const segments = packets.filter(p => p.payload.length > 0);
  if (!segments.length) return [];
  const first = segments[0].seq;
  // "| 0" gives the distance as a signed number, so it also works when the 32-bit counter starts again.
  const sorted = segments
    .map(packet => ({ packet, start: (packet.seq - first) | 0 }))
    .sort((a, b) => a.start - b.start);

  const pieces = [];
  let piece = null;
  let total = 0;
  for (const { packet, start } of sorted) {
    if (total > MAX_STREAM) break;
    if (!piece || start > piece.end) {
      piece = { end: start, length: 0, texts: [], parts: [] };
      pieces.push(piece);
    }
    const data = packet.payload.subarray(piece.end - start); // skip what was already sent once
    if (data.length === 0) continue;
    piece.parts.push({ offset: piece.length, packet });
    piece.texts.push(latin1(data));
    piece.length += data.length;
    piece.end += data.length;
    total += data.length;
  }
  return pieces.map(({ texts, parts }) => ({
    text: texts.join(''),
    packetAt: offset => parts.findLast(part => part.offset <= offset).packet,
  }));
}
