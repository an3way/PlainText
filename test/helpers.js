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
