// What the network tells about each device, without reading a single message.
import { cleanName } from './names.js';
import { latin1 } from './parse/stream.js';
import { findTracker } from './trackers.js';

const PARTS = 48; // pieces of the activity strip
const MAX_SITES = 5;
const MAX_PROGRAMS = 5;

/* ---------- system ---------- */
// Each system starts with its own TTL and puts the TCP options into its own order.
const ORDERS = { '2,1,3,1,1,4': 'Windows', '2,4,8,1,3': 'Linux or Android', '2,1,3,1,1,8,4,0': 'an Apple system' };
const TTLS = { 64: ['Linux or Android', 'an Apple system'], 128: ['Windows'] };

export function optionOrder(options) {
  const kinds = [];
  for (let at = 0; at < options.length;) {
    const kind = options[at];
    kinds.push(kind);
    if (kind === 0) break;
    const length = kind === 1 ? 1 : options[at + 1];
    if (!(length >= 1)) break;
    at += length;
  }
  return kinds.join();
}

function guessSystem(sent) {
  const syn = sent.find(p => p.protocol === 'TCP' && p.syn && !p.ack && p.options);
  const start = [64, 128, 255].find(value => (syn ?? sent.find(p => p.ttl))?.ttl <= value);
  const byTtl = TTLS[start] ?? [];
  const byOrder = syn && ORDERS[optionOrder(syn.options)];
  if (byOrder) return { text: `Probably ${byOrder}`, sure: byTtl.includes(byOrder) ? 'Likely' : 'Guess' };
  return byTtl.length ? { text: `Maybe ${byTtl.join(', or ')}`, sure: 'Guess' } : null;
}

/* ---------- programs ---------- */
export function readUserAgent(text) {
  for (const [name, pattern] of [['Edge', /Edg\/(\d+)/], ['Opera', /OPR\/(\d+)/], ['Firefox', /Firefox\/(\d+)/], ['Chrome', /Chrome\/(\d+)/], ['Safari', /Version\/(\d+)[^]*Safari\//]]) {
    const match = pattern.exec(text);
    if (match) return `${name} ${match[1]}`;
  }
  return cleanName(text.split(' ')[0].replace('/', ' '));
}

// The first message of TLS lists what a program can do, and every browser has its own habits.
export function guessBrowser({ extensions = [] }) {
  const isPadded = extensions.some(type => (type & 0x0f0f) === 0x0a0a && type >> 8 === (type & 255)); // random numbers on purpose
  if (isPadded && extensions.some(type => type === 17513 || type === 17613)) return 'A browser made from Chromium, like Chrome or Edge';
  if (!isPadded && extensions.includes(28) && extensions.includes(34)) return 'Firefox or a browser made from it';
  return null;
}

function findPrograms(sent) {
  const programs = new Map();
  for (const p of sent) {
    if (programs.size >= MAX_PROGRAMS) break;
    const agent = p.http?.method && /\r\nuser-agent:[ \t]*([^\r\n]+)/i.exec(latin1(p.payload.subarray(0, 4096)))?.[1];
    const named = agent && readUserAgent(agent);
    if (named) programs.set(named, { text: named, basis: 'It says so itself in HTTP', sure: 'Guess' });
    const browser = p.connection?.hello && guessBrowser(p.connection.hello);
    if (browser && !programs.has(browser)) programs.set(browser, { text: browser, basis: 'From the start of an encrypted connection', sure: 'Guess' });
  }
  return [...programs.values()];
}

/* ---------- devices ---------- */
// map comes from buildMap. sources are the decoded packets in the same order as map.packets.
export function buildProfiles({ nodes, packets }, sources) {
  const end = packets.reduce((max, p) => Math.max(max, p.time), 0) || 1;
  const parts = new Map(Object.entries(nodes).filter(([, node]) => ['laptop', 'device', 'router'].includes(node.kind)).map(([key]) => [key, []]));
  packets.forEach((row, i) => {
    const entry = { row, source: sources[i] };
    if (row.from) parts.get(row.from)?.push({ ...entry, out: true });
    if (row.to && row.to !== row.from) parts.get(row.to)?.push({ ...entry, out: false });
  });
  return [...parts].filter(([, items]) => items.length).map(([key, items]) => {
    const activity = Array(PARTS).fill(0);
    const sites = new Map();
    const trackers = new Map();
    const seen = new Set();
    let bytes = 0;
    for (const { row, source: p, out } of items) {
      bytes += p.length;
      activity[Math.min(PARTS - 1, Math.floor(row.time / end * PARTS))] += p.length;
      const other = out ? row.to : row.from;
      if (nodes[other]?.kind === 'server' || nodes[other]?.kind === 'group') {
        const name = out ? row.toName : row.fromName;
        sites.set(name, (sites.get(name) ?? 0) + p.length);
      }
      // Counted once per connection. A name that was only looked up counts, too.
      const names = p.dns?.kind === 'DNS' && !p.dns.response && out ? p.dns.questions.map(q => q.name)
        : p.connection && !seen.has(p.connection) ? [p.connection.serverName ?? p.connection.host] : [];
      if (p.connection && !p.dns) seen.add(p.connection);
      for (const name of names) {
        const tracker = findTracker(name);
        if (!tracker) continue;
        if (!trackers.has(tracker.company)) trackers.set(tracker.company, { ...tracker, connections: 0, lookups: 0 });
        trackers.get(tracker.company)[p.dns ? 'lookups' : 'connections']++;
      }
    }
    const sent = items.filter(item => item.out).map(item => item.source);
    const { name, deviceName, maker } = nodes[key];
    return {
      key, name: key === 'you' ? deviceName ?? name : name, maker, bytes, packets: items.length, system: guessSystem(sent), programs: findPrograms(sent),
      activity, siteCount: sites.size, sites: [...sites].sort((a, b) => b[1] - a[1]).slice(0, MAX_SITES).map(([site, size]) => ({ name: site, bytes: size })),
      trackers: [...trackers.values()].sort((a, b) => b.connections - a.connections || b.lookups - a.lookups),
    };
  }).sort((a, b) => b.bytes - a.bytes);
}

const ADVICE = [
  [({ has }) => has('password'), 'Change the password that was sent without encryption, and use another one for every site. A password manager remembers them.'],
  [({ has }) => has('arp'), 'Find out which device pretends to be another one, and disconnect it.'],
  [({ has }) => has('weak'), 'Update or replace the devices that still use old encryption or none.'],
  [({ has }) => has('nohttps'), 'Turn on “HTTPS only” in your browser, so pages always come encrypted.'],
  [({ profiles }) => profiles.some(p => p.trackers.length), 'Use a browser with tracking protection, or an ad blocker. It stops most of the advertising companies listed here.'],
  [({ profiles }) => profiles.some(p => p.sites.length), 'Turn on encrypted DNS (“secure DNS”) in your browser. Then fewer people can see which sites you look up.'],
  [() => true, 'Look at the device list of your router from time to time, and remove what you don’t know.'],
  [() => true, 'Install updates soon. They close holes that attackers already know.'],
  [() => true, 'Give guests and smart home devices their own Wi-Fi network.'],
];
// kinds are the kinds of the findings.
export const giveAdvice = (profiles, kinds) =>
  ADVICE.filter(([fits]) => fits({ profiles, has: kind => kinds.includes(kind) })).slice(0, 3).map(([, text]) => text);
