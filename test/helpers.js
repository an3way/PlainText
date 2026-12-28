// Builds decoded packets for tests, without a capture file.
export const ME = '192.168.1.20';
export const MY_MAC = '00:11:22:00:00:01';
export const ITS_MAC = '00:11:22:00:00:05';
export const bytes = text => Uint8Array.from(Buffer.from(text, 'utf8'));
export const fromHex = text => Uint8Array.from(Buffer.from(text, 'hex'));

let time = 1000;
export const setTime = value => { time = value; };
export const packet = (src, dst, srcPort, dstPort, payload = new Uint8Array(0), more = {}) => {
  time += 0.01;
  return {
    seconds: Math.floor(time), nanos: Math.round(time % 1 * 1e9), length: 54 + payload.length, protocol: 'TCP', src, dst, srcPort, dstPort,
    srcMac: src === ME ? MY_MAC : ITS_MAC, dstMac: dst === ME ? MY_MAC : ITS_MAC,
    seq: 1, syn: false, ack: true, rst: false, fin: false, dns: null, payload, ...more,
  };
};

// A whole TCP conversation: [['client', bytes], ['server', bytes], ...].
export function talk(address, port, lines, { clientPort = 50000, client = ME } = {}) {
  const next = { client: 1, server: 1 };
  const result = [
    packet(client, address, clientPort, port, undefined, { syn: true, ack: false, seq: 0 }),
    packet(address, client, port, clientPort, undefined, { syn: true, seq: 0 }),
    packet(client, address, clientPort, port),
  ];
  for (const [side, data] of lines) {
    const payload = typeof data === 'string' ? bytes(data) : data;
    for (let i = 0; i < payload.length; i += 1400) {
      const part = payload.subarray(i, i + 1400);
      result.push(side === 'client' ? packet(client, address, clientPort, port, part, { seq: next.client }) : packet(address, client, port, clientPort, part, { seq: next.server }));
      next[side] += part.length;
    }
  }
  return result;
}

/* ---------- capture files ---------- */
const u16 = value => [value >> 8 & 255, value & 255];
const u32 = value => [...u16(value >>> 16), ...u16(value & 0xffff)];
const mac = text => text.split(':').map(part => parseInt(part, 16));
const ip = text => text.split('.').map(Number);

function sum(data) {
  let total = 0;
  for (let i = 0; i < data.length; i += 2) total += data[i] << 8 | (data[i + 1] ?? 0);
  while (total > 0xffff) total = (total & 0xffff) + (total >> 16);
  return ~total & 0xffff;
}

function encode(p) {
  const macs = [...mac(p.dstMac ?? 'ff:ff:ff:ff:ff:ff'), ...mac(p.srcMac)];
  if (p.arp) return [...macs, 8, 6, 0, 1, 8, 0, 6, 4, 0, p.arp.asks ? 1 : 2, ...mac(p.arp.mac), ...ip(p.arp.address), ...mac(p.arp.targetMac), ...ip(p.arp.target)];
  const flags = p.fin | p.syn << 1 | p.rst << 2 | p.ack << 4;
  const inner = p.protocol === 'TCP'
    ? [...u16(p.srcPort), ...u16(p.dstPort), ...u32(p.seq), ...u32(p.ackSeq ?? 0), 0x50, flags, 0xff, 0xff, 0, 0, 0, 0, ...p.payload]
    : [...u16(p.srcPort), ...u16(p.dstPort), ...u16(8 + p.payload.length), 0, 0, ...p.payload];
  const head = [0x45, 0, ...u16(20 + inner.length), 0, 0, 0x40, 0, 64, p.protocol === 'TCP' ? 6 : 17, 0, 0, ...ip(p.src), ...ip(p.dst)];
  [head[10], head[11]] = u16(sum(head));
  return [...macs, 8, 0, ...head, ...inner];
}

// Writes packets as a real .pcap file, so Wireshark can check the same traffic.
export function toPcap(packets) {
  const parts = [Buffer.from([...u32(0xa1b23c4d), 0, 2, 0, 4, ...u32(0), ...u32(0), ...u32(262144), ...u32(1)])];
  for (const p of packets) {
    const data = encode(p);
    parts.push(Buffer.from([...u32(p.seconds), ...u32(p.nanos), ...u32(data.length), ...u32(data.length)]), Buffer.from(data));
  }
  return new Uint8Array(Buffer.concat(parts));
}
