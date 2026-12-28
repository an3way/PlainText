// TLS: the encryption of HTTPS. Its first message, the ClientHello, is still readable
// and normally contains the name of the site.

const HANDSHAKE = 22;
const CLIENT_HELLO = 1;
const SERVER_NAME = 0;
const ENCRYPTED_HELLO = 0xfe0d;
const MAX_SEGMENTS = 32;

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];

export const isTls = data => data.length >= 3 && data[0] >= 20 && data[0] <= 23 && data[1] === 3 && data[2] <= 4;

// Names come from the packet, so only normal host names are accepted.
export const cleanHost = text => /^[a-z0-9._-]{1,253}$/i.test(text) ? text.toLowerCase() : null;

const NEED_MORE = { done: false, serverName: null };
const NO_NAME = { done: true, serverName: null };

// Returns { done, serverName }. done is false while the message is still incomplete.
export function readClientHello(data) {
  // One message can be spread over several TLS records, so join their contents.
  const parts = [];
  let size = 0;
  let needed = Infinity;
  for (let offset = 0; size < needed;) {
    if (data.length < offset + 5) return NEED_MORE;
    if (data[offset] !== HANDSHAKE || !isTls(data.subarray(offset))) return NO_NAME;
    const length = u16(data, offset + 3);
    if (length === 0) return NO_NAME;
    if (data.length < offset + 5 + length) return NEED_MORE;
    parts.push(...data.subarray(offset + 5, offset + 5 + length));
    size += length;
    offset += 5 + length;
    if (parts[0] !== CLIENT_HELLO) return NO_NAME;
    if (size >= 4) needed = 4 + (parts[1] << 16 | parts[2] << 8 | parts[3]);
  }
  return { done: true, serverName: readHello(Uint8Array.from(parts.slice(0, needed))).serverName };
}

// Reads a ClientHello without the record around it. QUIC sends it like this too.
export function readHello(hello) {
  const found = { serverName: null, mayHideName: false, random: hello.subarray(6, 38), extensions: [] };
  let offset = 4 + 2 + 32;                       // message header, version, random
  offset += 1 + hello[offset];                   // session id
  offset += 2 + u16(hello, offset);              // list of ciphers
  offset += 1 + hello[offset];                   // compression
  offset += 2;                                   // length of all extensions
  // Reading past the end gives NaN or undefined, and then these comparisons are false.
  while (offset + 4 <= hello.length) {
    const type = u16(hello, offset);
    const length = u16(hello, offset + 2);
    offset += 4;
    if (offset + length > hello.length) break;
    if (found.extensions.length < 100) found.extensions.push(type);
    // Encrypted ClientHello. Browsers also send an empty one, so the name is not hidden for sure.
    if (type === ENCRYPTED_HELLO) found.mayHideName = true;
    if (type === SERVER_NAME && length >= 5) {
      const nameLength = u16(hello, offset + 3);
      if (5 + nameLength > length) break;
      found.serverName = cleanHost(String.fromCharCode(...hello.subarray(offset + 5, offset + 5 + Math.min(nameLength, 254))));
    }
    offset += length;
  }
  return found;
}

// A ClientHello is often bigger than one packet. This collects the pieces in the right order.
export function createHelloReader(firstSeq) {
  const waiting = new Map();
  let next = firstSeq;
  let data = new Uint8Array(0);
  let segments = 0;
  return (seq, payload) => {
    if (++segments > MAX_SEGMENTS) return NO_NAME;
    waiting.set(seq, payload);
    while (waiting.has(next)) {
      const piece = waiting.get(next);
      waiting.delete(next);
      const joined = new Uint8Array(data.length + piece.length);
      joined.set(data);
      joined.set(piece, data.length);
      data = joined;
      next = (next + piece.length) >>> 0; // the counter starts again after 32 bits
    }
    return readClientHello(data);
  };
}
