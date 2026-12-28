// Large uploads: a device sent much more than it received. Stolen data looks like this, a backup too.
import { formatBytes } from '../format.js';
import { isGroupAddress, isPrivate } from '../parse/connections.js';

const MIN_SENT = 5e6;
const MIN_RATIO = 5;

export function findUploads({ connections, own }) {
  const pairs = new Map();
  for (const c of connections) {
    const { client, server } = c;
    // Only what the device that opened the connection sent. The other way round it is a normal download.
    if (client.address === server.address || isGroupAddress(server.address)) continue;
    if (!own.includes(client.address) && !isPrivate(client.address)) continue;
    const key = `${client.address} ${server.address}`;
    if (!pairs.has(key)) pairs.set(key, { client: client.address, server: server.address, name: null, sent: 0, received: 0, packets: [] });
    const pair = pairs.get(key);
    pair.name ??= c.serverName ?? c.host;
    for (const p of c.list) {
      if (!p.size) continue;
      if (p.fromClient) {
        pair.sent += p.length;
        pair.packets.push(p);
      } else pair.received += p.length;
    }
  }
  return [...pairs.values()].filter(({ sent, received }) => sent >= MIN_SENT && sent >= received * MIN_RATIO).map(({ client, server, name, sent, received, packets }) => ({
    kind: 'upload', title: 'A device sent a lot of data', short: 'Large upload',
    proof: [`${client} → ${name ?? server}\nsent      ${formatBytes(sent)}\nreceived  ${formatBytes(received)}`],
    what: `${client} sent ${formatBytes(sent)} to ${name ?? server} and got only ${formatBytes(received)} back.`,
    why: 'Stolen data leaves a network like this. A backup, a sent video or a cloud drive looks the same.',
    fix: 'Check whether you started a backup or an upload at this time. If not, find out which program did.',
    sure: 'Sure about the amount, not about the reason.',
    packets,
  }));
}
