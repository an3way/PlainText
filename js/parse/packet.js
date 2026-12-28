// Opens one packet layer by layer: link, IP, TCP or UDP, DNS.
import { readArp } from './arp.js';
import { readLink } from './ethernet.js';
import { readIp } from './ip.js';
import { readTcp } from './tcp.js';
import { readUdp } from './udp.js';
import { readDns } from './dns.js';
import { readDhcp } from './dhcp.js';
import { readNetbios } from './netbios.js';
import { readSsdp } from './ssdp.js';

const NAMES = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };

// The same message format is used for sites (DNS) and for devices nearby (mDNS, LLMNR).
const DNS_PORTS = { 53: 'DNS', 5353: 'mDNS', 5355: 'LLMNR' };

function findDns(packet, payload) {
  const kind = DNS_PORTS[packet.srcPort] ?? DNS_PORTS[packet.dstPort];
  if (!kind) return null;
  let message = payload;
  if (packet.protocol === 'TCP') { // over TCP the length of the message comes first
    if (payload.length < 2) return null;
    const length = payload[0] << 8 | payload[1];
    if (length > payload.length - 2) return null;
    message = payload.subarray(2, 2 + length);
  }
  const dns = readDns(message);
  return dns && { kind, ...dns };
}

// Messages in which devices tell something about themselves, by port.
const ABOUT_DEVICES = { 67: ['dhcp', readDhcp], 68: ['dhcp', readDhcp], 137: ['netbios', readNetbios], 1900: ['ssdp', readSsdp] };

// Damaged or unknown layers are left out, the layers around them stay.
export function decodePacket({ seconds, nanos, linkType, originalLength, data }) {
  const packet = { seconds, nanos, length: originalLength, protocol: 'other' };
  const link = readLink(linkType, data);
  if (!link) return packet;
  packet.srcMac = link.srcMac;
  packet.dstMac = link.dstMac;
  if (link.network === 'ARP') {
    packet.protocol = 'ARP';
    packet.arp = readArp(link.payload);
  }
  if (link.network !== 'IPv4' && link.network !== 'IPv6') return packet;

  const ip = readIp(link.network, link.payload);
  if (!ip) return packet;
  packet.src = ip.src;
  packet.dst = ip.dst;
  packet.ttl = ip.ttl;
  packet.protocol = NAMES[ip.protocol] ?? 'other';
  if (ip.laterFragment) return packet;

  const transport = packet.protocol === 'TCP' ? readTcp(ip.payload)
    : packet.protocol === 'UDP' ? readUdp(ip.payload)
    : null;
  if (!transport) return packet;
  Object.assign(packet, transport);
  packet.dns = findDns(packet, transport.payload);
  const about = packet.protocol === 'UDP' && (ABOUT_DEVICES[packet.dstPort] ?? ABOUT_DEVICES[packet.srcPort]);
  if (about) packet[about[0]] = about[1](transport.payload);
  return packet;
}
