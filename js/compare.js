// Compares two recordings of a network. New does not mean dangerous.
import { describeMac } from './makers.js';
import { collectDeviceNames } from './names.js';
import { isGroupAddress, isPrivate } from './parse/connections.js';

const isRandom = mac => (parseInt(mac.slice(0, 2), 16) & 3) === 2;

// What is remembered of a recording.
export function takeSnapshot({ packets, connections, own, makers = null }) {
  const isLocal = address => isPrivate(address) || own.includes(address);
  const nameOf = collectDeviceNames(packets);
  const cards = new Map(); // MAC, or the address without one → addresses
  const note = (address, mac) => {
    if (!address || address === '0.0.0.0' || !isLocal(address) || isGroupAddress(address)) return;
    const key = mac ?? address;
    if (!cards.has(key)) cards.set(key, new Set());
    cards.get(key).add(address);
  };
  let bytes = 0;
  for (const p of packets) {
    bytes += p.length;
    note(p.src, p.srcMac); // only who sent something was really there
    if (p.arp) note(p.arp.address, p.arp.mac);
  }
  const devices = [...cards].map(([key, addresses]) => {
    const mac = key.includes(':') && key.length === 17 ? key : null;
    const list = [...addresses];
    return { mac, name: nameOf(list, mac).name, address: list.find(a => !a.includes(':')) ?? list[0], maker: describeMac(mac, makers), isRandom: Boolean(mac) && isRandom(mac) };
  });
  const sites = new Set();
  const addresses = new Set();
  const ports = new Set();
  for (const c of connections) {
    const { address, port } = c.server;
    if (isLocal(address)) {
      if (c.synAck) ports.add(`${address} port ${port}`);
    } else if (!isGroupAddress(address)) {
      const name = c.serverName ?? c.host;
      if (name) sites.add(name);
      else addresses.add(address);
    }
  }
  const times = packets.filter(p => p.seconds !== null).map(p => p.seconds);
  const duration = times.reduce((max, t) => Math.max(max, t), 0) - times.reduce((min, t) => Math.min(min, t), Infinity);
  return { devices, sites: [...sites], addresses: [...addresses], ports: [...ports], bytes, duration: Math.max(1, duration || 0) };
}

const isSameDevice = (a, b) => {
  if (a.mac && a.mac === b.mac) return true;
  if (a.mac && b.mac && !a.isRandom && !b.isRandom) return false;
  // Phones change their random address, but often keep their name.
  return a.name ? a.name === b.name : !(a.mac && b.mac) && a.address === b.address;
};

export function compare(before, now) {
  const without = (list, other, same = (a, b) => a === b) => list.filter(a => !other.some(b => same(a, b)));
  const missing = (a, b) => { // the same with a set, because there can be thousands
    const known = new Set(b);
    return a.filter(entry => !known.has(entry));
  };
  return {
    newDevices: without(now.devices, before.devices, isSameDevice), goneDevices: without(before.devices, now.devices, isSameDevice),
    newSites: missing(now.sites, before.sites), goneSites: missing(before.sites, now.sites),
    newAddresses: missing(now.addresses, before.addresses), newPorts: missing(now.ports, before.ports),
    bytesBefore: before.bytes, bytesNow: now.bytes,
    speedBefore: before.bytes / before.duration, speedNow: now.bytes / now.duration,
  };
}
