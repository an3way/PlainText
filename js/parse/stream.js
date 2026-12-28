// Puts the data of a TCP connection back in order. A login form can be split over several packets.

const MAX_STREAM = 1024 * 1024; // enough for logins, and a big upload cannot fill the memory

// One character per byte, so positions in the text are positions in the data.
export function latin1(data) {
  let text = '';
  for (let i = 0; i < data.length; i += 4096) text += String.fromCharCode(...data.subarray(i, i + 4096));
  return text;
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
