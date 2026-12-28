// UDP: single messages without a connection and without confirmation.

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];

// Returns null if the packet is damaged.
export function readUdp(data) {
  if (data.length < 8) return null;
  const length = u16(data, 4) || data.length; // zero is allowed for very big IPv6 packets
  if (length < 8) return null;
  return {
    srcPort: u16(data, 0),
    dstPort: u16(data, 2),
    payload: data.subarray(8, length),
  };
}
