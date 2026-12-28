// DHCP: a device joins the network, tells its name and asks the router for an address.

const FIXED = 236; // bytes before the options
const MAGIC = [99, 130, 83, 99]; // marks the start of the options
const TYPES = { 1: 'discover', 2: 'offer', 3: 'request', 4: 'decline', 5: 'ack', 6: 'nak', 7: 'release', 8: 'inform' };
const PAD = 0;
const HOST_NAME = 12;
const REQUESTED_ADDRESS = 50;
const MESSAGE_TYPE = 53;
const END = 255;

const decoder = new TextDecoder();
const readAddress = (data, offset) => {
  const address = data.subarray(offset, offset + 4).join('.');
  return address === '0.0.0.0' ? null : address;
};

// Returns null if this is not a readable DHCP message.
export function readDhcp(data) {
  if (data.length < FIXED + 4 || MAGIC.some((byte, i) => data[FIXED + i] !== byte)) return null;
  if ((data[0] !== 1 && data[0] !== 2) || data[2] !== 6) return null; // 6 bytes: a normal MAC address
  const fromClient = data[0] === 1;
  const message = {
    type: null, fromClient,
    mac: Array.from(data.subarray(28, 34), b => b.toString(16).padStart(2, '0')).join(':'),
    hostname: null,
    address: readAddress(data, fromClient ? 12 : 16),
  };
  for (let offset = FIXED + 4; offset < data.length && data[offset] !== END;) {
    if (data[offset] === PAD) {
      offset++;
      continue;
    }
    const length = data[offset + 1];
    const start = offset + 2;
    if (length === undefined || start + length > data.length) break; // cut off, keep what was read
    if (data[offset] === MESSAGE_TYPE && length === 1) message.type = TYPES[data[start]] ?? null;
    if (data[offset] === HOST_NAME) message.hostname = decoder.decode(data.subarray(start, start + length));
    if (data[offset] === REQUESTED_ADDRESS && length === 4 && fromClient) message.address ??= readAddress(data, start);
    offset = start + length;
  }
  return message;
}
