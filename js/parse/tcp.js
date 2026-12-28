// TCP: a connection that is opened, confirmed and closed.

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];
const u32 = (data, offset) => u16(data, offset) * 65536 + u16(data, offset + 2);

// Returns null if the packet is damaged.
export function readTcp(data) {
  if (data.length < 20) return null;
  const headerLength = (data[12] >> 4) * 4;
  if (headerLength < 20 || headerLength > data.length) return null;
  const flags = data[13];
  return {
    srcPort: u16(data, 0),
    dstPort: u16(data, 2),
    seq: u32(data, 4),
    fin: (flags & 0x01) !== 0, // finished sending
    syn: (flags & 0x02) !== 0, // wants to open a connection
    rst: (flags & 0x04) !== 0, // refuses or breaks it
    ack: (flags & 0x10) !== 0, // confirms what has arrived
    window: u16(data, 14), // how much it is ready to receive
    options: data.subarray(20, headerLength),
    payload: data.subarray(headerLength),
  };
}
