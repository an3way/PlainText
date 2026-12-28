// IP: which computer sent the packet and which one should get it.

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];

const ipv4Address = (data, offset) => data.subarray(offset, offset + 4).join('.');

// Eight groups in hex, with the longest run of zero groups written as "::".
export function ipv6Address(data, offset = 0) {
  const groups = Array.from({ length: 8 }, (_, i) => u16(data, offset + i * 2));
  if (groups.slice(0, 5).every(g => g === 0) && groups[5] === 0xffff) {
    return '::ffff:' + ipv4Address(data, offset + 12); // an IPv4 address inside IPv6
  }
  let bestStart = -1;
  let bestLength = 1; // a single zero group is not shortened
  for (let start = 0; start < 8; start++) {
    let length = 0;
    while (start + length < 8 && groups[start + length] === 0) length++;
    if (length > bestLength) [bestStart, bestLength] = [start, length];
  }
  const hex = part => part.map(g => g.toString(16)).join(':');
  if (bestStart < 0) return hex(groups);
  return hex(groups.slice(0, bestStart)) + '::' + hex(groups.slice(bestStart + bestLength));
}

function readIpv4(data) {
  if (data.length < 20 || data[0] >> 4 !== 4) return null;
  const headerLength = (data[0] & 0x0f) * 4;
  if (headerLength < 20 || headerLength > data.length) return null;
  // Short Ethernet frames are filled up with zeros, the total length shows where the packet really ends.
  // Zero means the network card filled it in after the recording.
  const totalLength = u16(data, 2) || data.length;
  if (totalLength < headerLength) return null;
  return {
    src: ipv4Address(data, 12),
    dst: ipv4Address(data, 16),
    protocol: data[9],
    ttl: data[8], // every router on the way takes one off
    laterFragment: (u16(data, 6) & 0x1fff) !== 0, // the ports are only in the first fragment
    payload: data.subarray(headerLength, totalLength),
  };
}

const HOP_BY_HOP = 0;
const ROUTING = 43;
const FRAGMENT = 44;
const AUTHENTICATION = 51;
const DESTINATION = 60;

function readIpv6(data) {
  if (data.length < 40 || data[0] >> 4 !== 6) return null;
  const end = Math.min(data.length, 40 + (u16(data, 4) || data.length));
  const packet = { src: ipv6Address(data, 8), dst: ipv6Address(data, 24), ttl: data[7], laterFragment: false };

  // Extra headers can stand between IP and TCP or UDP. Each one names the next.
  let protocol = data[6];
  let offset = 40;
  while ([HOP_BY_HOP, ROUTING, FRAGMENT, AUTHENTICATION, DESTINATION].includes(protocol)) {
    if (end - offset < 8) return null;
    if (protocol === FRAGMENT && u16(data, offset + 2) >> 3 !== 0) packet.laterFragment = true;
    const length = protocol === FRAGMENT ? 8
      : protocol === AUTHENTICATION ? (data[offset + 1] + 2) * 4
      : (data[offset + 1] + 1) * 8;
    protocol = data[offset];
    offset += length;
    if (offset > end) return null;
    if (packet.laterFragment) break;
  }
  return { ...packet, protocol, payload: data.subarray(offset, end) };
}

// Returns { src, dst, protocol, laterFragment, payload } or null if the packet is damaged.
export const readIp = (network, data) => network === 'IPv4' ? readIpv4(data) : readIpv6(data);
