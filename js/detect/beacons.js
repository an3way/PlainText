// Beacons: malware asks its owner for orders at regular times. Update checks and many apps do the same.
import { isGroupAddress } from '../parse/connections.js';
import { findRhythm, isRegular } from '../repeats.js';

const NORMAL_PORTS = [53, 67, 123, 137, 1900, 5353, 5355]; // names, addresses and clocks are regular anyway
const timeOf = p => p.seconds + p.nanos / 1e9;

export function findBeacons({ connections }) {
  const groups = new Map();
  for (const c of connections) {
    const { client, server } = c;
    if (client.address === server.address || isGroupAddress(server.address) || NORMAL_PORTS.includes(server.port)) continue;
    if (c.list[0].seconds === null) continue;
    const key = `${c.protocol} ${client.address} ${server.address} ${server.port}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  return [...groups.values()].flatMap(group => {
    const starts = group.map(c => timeOf(c.list[0])).sort((a, b) => a - b);
    const rhythm = findRhythm(starts);
    if (!rhythm) return [];
    const [{ client, server }] = group;
    const name = group.map(c => c.serverName ?? c.host).find(Boolean) ?? server.address;
    const sameSize = isRegular(group.map(c => c.bytes));
    return {
      kind: 'beacon', filter: group[0].protocol === 'TCP' ? 'tcp.flags.syn == 1 && tcp.flags.ack == 0' : null, title: 'Regular contact, like on a timer', short: 'Regular contact',
      proof: [`${client.address} → ${name}, port ${server.port}\n${group.length} connections\nevery ${rhythm.interval.toFixed(1)} s, usually ±${rhythm.spread.toFixed(1)} s\n${sameSize ? 'about the same size each time' : 'different sizes'}`],
      what: `${client.address} contacted ${name} ${group.length} times, about every ${Math.round(rhythm.interval)} seconds. This is a program and not a person.`,
      why: 'Malware asks for new orders like this. Update checks, mail and weather apps look exactly the same.',
      fix: 'Find out which program does it and whether you know the site. A known program with a known site is fine.',
      sure: sameSize ? 'Likely automatic, because time and size repeat. This does not say whether it is harmful.'
        : 'A guess that it is automatic, because only the time repeats. This does not say whether it is harmful.',
      packets: group.map(c => c.list[0]),
    };
  });
}
