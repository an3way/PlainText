// Groups packets into connections and finds the computer that made the recording.
import { CaptureError } from './error.js';
import { isLoopback, isSupported, isWifi } from './ethernet.js';
import { readHttp } from './http.js';
import { decodePacket } from './packet.js';
import { createHelloReader, isTls } from './tls.js';

/* ---------- connections ---------- */
export function groupConnections(packets) {
  const connections = [];
  const open = new Map(); // the newest connection for each pair of addresses and ports

  for (const p of packets) {
    if (p.srcPort === undefined) continue;
    const from = `${p.src} ${p.srcPort}`;
    const to = `${p.dst} ${p.dstPort}`;
    const key = p.protocol + ' ' + (from < to ? `${from} ${to}` : `${to} ${from}`);
    const asksToOpen = p.protocol === 'TCP' && p.syn && !p.ack;

    let c = open.get(key);
    // Ports are used again later. A SYN with a new number starts a new connection,
    // with the same number it is only a repeated attempt.
    if (!c || (asksToOpen && c.synSeq !== p.seq)) {
      c = {
        protocol: p.protocol,
        client: { address: p.src, port: p.srcPort },
        server: { address: p.dst, port: p.dstPort },
        synSeq: null,
        synAck: false,
        opened: false, // SYN, SYN-ACK and ACK were all seen
        refused: false,
        tls: false,
        http: false,
        serverName: null, // site name from the TLS ClientHello
        host: null, // site name from an HTTP request
        readHello: null,
        nameFrom: null, // where serverName comes from: TLS, QUIC or certificate
        packets: 0,
        bytes: 0,
        list: [], // its packets
      };
      // Without a SYN, guess: servers normally have the low port number.
      const answersFirst = p.protocol === 'TCP' && p.syn && p.ack;
      if (answersFirst || (!asksToOpen && p.srcPort < 1024 && p.dstPort >= 1024)) {
        [c.client, c.server] = [c.server, c.client];
      }
      connections.push(c);
      open.set(key, c);
    }
    p.connection = c;
    p.size = p.payload.length;
    c.packets++;
    c.bytes += p.length;
    c.list.push(p);
    p.fromClient = p.src === c.client.address && p.srcPort === c.client.port;

    if (p.protocol === 'TCP') {
      const { fromClient } = p;
      if (asksToOpen) c.synSeq = p.seq;
      else if (p.syn && p.ack && c.synSeq !== null) c.synAck = true;
      else if (p.ack && !p.rst && fromClient && c.synAck) c.opened = true;
      if (p.rst && !fromClient && c.synSeq !== null && !c.synAck) c.refused = true;
      if (p.size > 0) lookInside(c, p, fromClient);
    }
  }
  return connections;
}

// Finds out what the connection carries and the name of the site.
function lookInside(c, p, fromClient) {
  if (!c.tls && !c.readHello && isTls(p.payload)) {
    c.tls = true;
    if (fromClient) {
      p.hello = p.payload[0] === 22;
      c.readHello = createHelloReader(p.seq);
    }
  }
  if (c.readHello && fromClient) {
    const { done, serverName } = c.readHello(p.seq, p.payload);
    if (done) {
      c.serverName = serverName;
      c.nameFrom = serverName && 'TLS';
      c.readHello = null;
    }
  }
  if (c.tls) return;
  p.http = readHttp(p.payload);
  if (p.http) c.http = true;
  if (p.http?.host) c.host ??= p.http.host;
}

/* ---------- own computer ---------- */
export const isGroupAddress = address =>
  /^(22[4-9]|23\d)\./.test(address) || address.endsWith('.255') || address.startsWith('ff') ||
  address === '0.0.0.0' || address === '::';

export const isPrivate = address =>
  /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(address) || /^(fe[89ab]|f[cd])/.test(address) || address === '::1';

const MAX_OWN_ADDRESSES = 16;

// The recording computer takes part in almost all traffic, so it talks to the most addresses.
// This is a guess: a recording made on a router can fool it.
export function findOwnAddresses(packets) {
  const stats = new Map();
  const addressStats = address => {
    if (!stats.has(address)) stats.set(address, { address, peers: new Set(), packets: 0 });
    return stats.get(address);
  };
  for (const p of packets) {
    if (!p.src || isGroupAddress(p.src) || isGroupAddress(p.dst)) continue;
    addressStats(p.src).peers.add(p.dst);
    addressStats(p.dst).peers.add(p.src);
    addressStats(p.src).packets++;
    addressStats(p.dst).packets++;
  }
  const [best] = [...stats.values()].sort((a, b) =>
    b.peers.size - a.peers.size || isPrivate(b.address) - isPrivate(a.address) || b.packets - a.packets);
  if (!best) return [];

  // One computer often has several addresses, for example IPv4 and IPv6.
  // They all leave from the same network card, so they share its MAC address.
  const mac = packets.find(p => p.src === best.address && p.srcMac)?.srcMac;
  if (!mac) return [best.address];
  const own = new Set([best.address]);
  for (const p of packets) {
    if (p.srcMac === mac && p.src && !isGroupAddress(p.src)) own.add(p.src);
  }
  // A router passes on packets for many addresses, those are not its own.
  return own.size > MAX_OWN_ADDRESSES ? [best.address] : [...own];
}

// Inside one computer every sender is that computer.
function ownAddresses(packets, loopback) {
  if (!loopback) return findOwnAddresses(packets);
  return [...new Set(packets.filter(p => p.src && !isGroupAddress(p.src)).map(p => p.src))];
}

/* ---------- everything together ---------- */
export function analyze(rawPackets) {
  const readable = rawPackets.filter(p => isSupported(p.linkType));
  if (rawPackets.length > 0 && readable.length === 0) {
    const { linkType } = rawPackets[0];
    throw new CaptureError(isWifi(linkType)
      ? 'This is a Wi-Fi recording in monitor mode. It is not supported yet. Record normal Wi-Fi traffic instead.'
      : `This kind of recording (link type ${linkType}) is not supported yet.`);
  }
  const packets = readable.map(decodePacket);
  const loopback = readable.length > 0 && readable.every(p => isLoopback(p.linkType));

  const lookups = new Set(); // names of sites, without devices nearby
  for (const { dns } of packets) {
    if (dns?.kind === 'DNS') for (const q of dns.questions) lookups.add(q.name);
  }
  return {
    packets,
    connections: groupConnections(packets),
    own: ownAddresses(packets, loopback),
    loopback,
    lookups: [...lookups],
    skipped: rawPackets.length - readable.length,
  };
}
