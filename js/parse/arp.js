// ARP: finds the network card (MAC address) for an address in the local network.
// Nobody checks the answers, so a device can claim an address that is not its own.
const mac = (data, offset) => Array.from(data.subarray(offset, offset + 6), b => b.toString(16).padStart(2, '0')).join(':');
const address = (data, offset) => data.subarray(offset, offset + 4).join('.');

// Returns null if it is damaged or not about IPv4 over Ethernet.
export function readArp(data) {
  if (data.length < 28) return null;
  const start = Array.from(data.subarray(0, 6)).join();
  const operation = data[6] << 8 | data[7];
  if (start !== '0,1,8,0,6,4' || (operation !== 1 && operation !== 2)) return null;
  return { asks: operation === 1, mac: mac(data, 8), address: address(data, 14), targetMac: mac(data, 18), target: address(data, 24) };
}
