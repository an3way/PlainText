// The outer layer: how a packet travels to the next device.
// Finds out what is inside and where it starts.

const IPV4 = 0x0800;
const IPV6 = 0x86dd;
const VLAN_TAGS = [0x8100, 0x88a8];

// Link types are numbers from the capture file: https://www.tcpdump.org/linktypes.html
const ETHERNET = 1;
const LOOPBACK = [0, 108];
const RAW_IP = [12, 101, 228, 229];
const LINUX_ANY = 113;
const LINUX_ANY_2 = 276;
const WIFI = [105, 119, 127, 163, 192];

export const isWifi = linkType => WIFI.includes(linkType);
export const isLoopback = linkType => LOOPBACK.includes(linkType);
export const isSupported = linkType =>
  linkType === ETHERNET || linkType === LINUX_ANY || linkType === LINUX_ANY_2 || isLoopback(linkType) || RAW_IP.includes(linkType);

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];
const macAddress = (data, offset) =>
  Array.from(data.subarray(offset, offset + 6), b => b.toString(16).padStart(2, '0')).join(':');

function inside(type, data, offset, macs = {}) {
  const network = type === IPV4 ? 'IPv4' : type === IPV6 ? 'IPv6' : type === 0x0806 ? 'ARP' : 'other';
  return { network, payload: data.subarray(offset), ...macs };
}

function readEthernet(data) {
  if (data.length < 14) return null;
  const macs = { dstMac: macAddress(data, 0), srcMac: macAddress(data, 6) };
  let offset = 12;
  // Tags of virtual networks sit in front of the real type.
  while (VLAN_TAGS.includes(u16(data, offset))) {
    offset += 4;
    if (data.length < offset + 2) return null;
  }
  return inside(u16(data, offset), data, offset + 2, macs);
}

// Without a type field, the first four bits of an IP packet give its version.
function readRawIp(data, offset) {
  if (data.length <= offset) return null;
  const version = data[offset] >> 4;
  return inside(version === 4 ? IPV4 : version === 6 ? IPV6 : 0, data, offset);
}

// Returns { network, payload, srcMac, dstMac } or null if the packet is cut off.
export function readLink(linkType, data) {
  if (linkType === ETHERNET) return readEthernet(data);
  if (isLoopback(linkType)) return readRawIp(data, 4); // 4 bytes that differ between systems
  if (RAW_IP.includes(linkType)) return readRawIp(data, 0);
  if (linkType === LINUX_ANY) return data.length < 16 ? null : inside(u16(data, 14), data, 16);
  if (linkType === LINUX_ANY_2) return data.length < 20 ? null : inside(u16(data, 0), data, 20);
  return null;
}
