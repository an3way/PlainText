// Who talked to whom, how much and how long. The same as "Conversations" in Wireshark.
import { encryptionOf } from '../data/table.js';

const timeOf = p => p.seconds === null ? null : p.seconds + p.nanos / 1e9;

export function buildTalks(connections, place) {
  return connections.map((c, id) => {
    const first = c.list[0];
    const { time, from, to } = place(first);
    let last = timeOf(first);
    let up = 0;
    for (const p of c.list) {
      last = Math.max(last, timeOf(p));
      if (p.fromClient) up += p.length;
    }
    const [client, server] = first.fromClient ? [from, to] : [to, from];
    return {
      id, time, client, server, protocol: c.protocol, port: c.server.port, packets: c.packets, bytes: c.bytes, up, down: c.bytes - up,
      duration: Math.max(0, last - timeOf(first)), encryption: encryptionOf(c), hasContent: c.list.some(p => p.size > 0),
    };
  });
}

// Takes the packets of the page. Every packet counts once, for its highest known protocol.
export function countProtocols(packets) {
  const counts = new Map();
  let total = 0;
  for (const { type, length = 0 } of packets) {
    if (!counts.has(type)) counts.set(type, { name: type, packets: 0, bytes: 0 });
    counts.get(type).packets++;
    counts.get(type).bytes += length;
    total += length;
  }
  return [...counts.values()].sort((a, b) => b.bytes - a.bytes).map(entry => ({ ...entry, share: total ? entry.bytes / total : 0 }));
}
