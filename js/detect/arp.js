// ARP spoofing: a device claims the address of another one, so that the traffic goes through it.
import { isPrivate } from '../parse/connections.js';

const MIN_REPEATS = 3; // answers that nobody asked for
const ASKED = 5;       // seconds in which an answer belongs to a question
const MAX_SHOWN = 6;
// Routers that work as a pair share an address on purpose. These MAC addresses are reserved for that.
const SHARED = /^00:00:(5e:00:0[12]|0c:07:ac)|^00:07:b4/;

const timeOf = p => p.seconds + p.nanos / 1e9;

export function findArpSpoofing({ packets }) {
  const claims = new Map(); // address → [{ mac, time, packet, asked }]
  const cards = new Map(); // MAC → addresses it claims
  const questions = new Map(); // address → time of the last question
  const gateways = new Set(); // MACs that pass on packets to the internet
  for (const p of packets) {
    if (p.src && p.dst && !isPrivate(p.dst) && isPrivate(p.src) && p.dstMac) gateways.add(p.dstMac);
    if (!p.arp || p.seconds === null) continue;
    const time = timeOf(p);
    const { asks, mac, address, target } = p.arp;
    if (address !== '0.0.0.0' && !SHARED.test(mac)) {
      if (!claims.has(address)) claims.set(address, []);
      claims.get(address).push({ mac, time, packet: p, asked: asks || time - (questions.get(address) ?? -Infinity) <= ASKED });
      if (!asks) questions.delete(address); // one question, one answer
      if (!cards.has(mac)) cards.set(mac, new Set());
      cards.get(mac).add(address);
    }
    if (asks && target !== address) questions.set(target, time);
  }

  const findings = [];
  for (const [address, all] of claims) {
    const macs = [...new Set(all.map(claim => claim.mac))];
    if (macs.length < 2) continue;
    // The one that claims several addresses is the more likely liar, otherwise the one that came later.
    const suspect = macs.reduce((a, b) => cards.get(b).size >= cards.get(a).size ? b : a);
    const others = macs.filter(mac => mac !== suspect);
    const repeats = all.filter(claim => claim.mac === suspect && !claim.asked).length;
    const isRouter = macs.some(mac => gateways.has(mac));
    const first = all.findIndex(claim => claim.mac === suspect);
    const last = all.findLastIndex(claim => claim.mac === suspect);
    const isMixed = all.slice(first, last).some(claim => claim.mac !== suspect);
    // An address that simply moves to another device changes its card once and quietly.
    const signs = [cards.get(suspect).size > 1, repeats >= MIN_REPEATS, isMixed].filter(Boolean).length;
    if (!signs && !isRouter) continue;

    const start = all[0].time;
    const shown = all.filter((claim, i) => i === 0 || claim.mac !== all[i - 1].mac);
    findings.push({
      kind: 'arp', filter: `arp.src.proto_ipv4 == ${address}`, address, mac: suspect,
      title: isRouter ? 'Two devices claim to be the router' : 'Two devices claim the same address',
      short: 'ARP spoofing',
      proof: [shown.slice(0, MAX_SHOWN).map(claim => `+${(claim.time - start).toFixed(2)}s  ${address} is at ${claim.mac}`).join('\n')
        + (shown.length > MAX_SHOWN ? `\nand ${shown.length - MAX_SHOWN} more changes` : '')],
      what: `The network cards ${others.join(', ')} and ${suspect} both say that they have the address ${address}. We suspect ${suspect}.`,
      why: 'Devices believe every such message. Whoever sends false ones can lead the traffic of others through their own device, and read or change everything that is not encrypted.',
      fix: 'Find the device with this MAC address in the device list of your router. If nobody knows it, disconnect it and change the Wi-Fi password.',
      sure: signs >= 2 ? 'Likely. Several signs fit an attack. A replaced or a second router can look similar.'
        : 'A guess. The router may have been replaced, a second one may take over, or the address may have moved to another device.',
      level: signs >= 2 ? 'Likely' : 'Guess',
      packets: all.map(claim => claim.packet),
    });
  }
  return findings;
}
