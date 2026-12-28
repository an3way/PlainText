// Tells the recording as a few short events in order of time.
// It speaks about the computer, never about the person, because packets do not show who acted.
//
// How sure an event is:
//   Sure    the packets show it directly
//   Likely  at least two different signs point to it
//   Guess   only one sign points to it
import { formatBytes, plural } from './format.js';

const MAX_EVENTS = 12;
const MAX_STARTS = 3;        // connections told one by one, the rest becomes one event
const LOOKUP_WINDOW = 10;    // seconds between a DNS answer and the connection that belongs to it

const LARGE = 1e6;           // bytes in one transfer
const PAUSE = 5;             // a longer pause, in seconds, ends a transfer
const STEADY_TIME = 20;      // seconds
const STEADY_SHARE = 0.8;    // of these seconds must contain data

const MIN_REPEATS = 5;       // connections
const MIN_INTERVAL = 5;      // seconds, because pages open many connections at once
const CLOSE_TO_MIDDLE = 0.15; // how far a value may be from the middle one
const REGULAR_SHARE = 0.8;   // of all values must be that close

const LEVELS = ['Guess', 'Likely', 'Sure'];
const bySigns = count => count >= 2 ? 'Likely' : 'Guess';
const weakest = (...levels) => LEVELS[Math.min(...levels.map(level => LEVELS.indexOf(level)))];

const middleValue = values => [...values].sort((a, b) => a - b)[values.length >> 1];
function isRegular(values) {
  const middle = middleValue(values);
  return values.filter(v => Math.abs(v - middle) <= middle * CLOSE_TO_MIDDLE).length >= values.length * REGULAR_SHARE;
}

/* ---------- places ---------- */
// Everything the computer talked to, with the packets as { row, source, index, out }.
function collectPlaces(rows, sources) {
  const places = new Map();
  rows.forEach((row, index) => {
    const node = row.from === 'you' ? row.to : row.from;
    if (!node || node === 'you') return;
    const out = row.from === 'you';
    const name = out ? row.toName : row.fromName; // inside a group the packet still knows its name
    const key = `${node} ${name}`; // two devices can have the same name
    if (!places.has(key)) places.set(key, { name, node, items: [], bytes: 0 });
    const place = places.get(key);
    place.items.push({ row, source: sources[index], index, out });
    place.bytes += sources[index].length;
  });
  return places;
}

// Which name was looked up when, for each address.
function collectLookups(rows, sources) {
  const lookups = new Map();
  sources.forEach(({ dns }, i) => {
    if (!dns?.response) return;
    for (const { value } of [...dns.answers, ...dns.additional]) {
      if (!value) continue;
      if (!lookups.has(value)) lookups.set(value, []);
      lookups.get(value).push(rows[i].time);
    }
  });
  return lookups;
}

// A name in the connection itself is sure. A name from DNS is only a sign, because
// sites share addresses. The second sign is a connection right after the lookup.
function nameLevel(place, lookups) {
  const { items, name } = place;
  const isShown = ({ source: { connection: c, src, dst } }) =>
    name === src || name === dst || (c && (c.serverName === name || c.host === name));
  if (place.kind || place.isProgram || place.isSelfNamed || items.some(isShown)) return 'Sure';
  const { row, source, out } = items[0];
  const times = lookups.get(out ? source.dst : source.src) ?? [];
  return bySigns(1 + times.some(time => row.time >= time && row.time - time <= LOOKUP_WINDOW));
}

/* ---------- what an event is based on ---------- */
const some = (list, max) => list.slice(0, max).join(', ') + (list.length > max ? ` and ${list.length - max} more` : '');

function basisOf(items) {
  const addresses = new Set();
  const ports = new Set();
  let bytes = 0;
  for (const { source: p, out } of items) {
    bytes += p.length;
    const address = out ? p.dst : p.src;
    if (address) addresses.add(address);
    if (p.connection) ports.add(p.connection.server.port);
  }
  const parts = [some([...addresses], 2)];
  if (ports.size > 3) parts.push(`${ports.size} ports`);
  else if (ports.size) parts.push(`port${ports.size > 1 ? 's' : ''} ${[...ports].join(', ')}`);
  return [...parts, plural(items.length, 'packet'), formatBytes(bytes)].filter(Boolean).join(', ');
}

/* ---------- start of the contact ---------- */
// The first event of a place: the text and the packets that show it.
function startOf({ items, name, kind }, me) {
  const first = items[0];
  const asks = first.source.protocol === 'TCP' && first.source.syn && !first.source.ack;
  if (kind === 'router') return { text: `${me} asked a DNS server for site names`, items };
  if (asks) {
    // Connected means that the other side agreed, so a SYN alone is not enough.
    const accepted = items.find(({ source }) => source.connection?.synAck)?.source.connection;
    if (accepted) {
      const text = first.out ? `${me} connected to ${name}` : `${name} connected to this computer`;
      return { text, items: items.filter(({ source }) => source.connection === accepted) };
    }
    const [who, whom] = first.out ? [me, name] : [name, 'this computer'];
    const refused = items.some(({ source }) => source.connection?.refused);
    return { text: refused ? `${who} tried to connect to ${whom}, but was refused` : `${who} tried to reach ${whom}, but got no answer`, items };
  }
  if (items.every(item => item.out)) return { text: `${me} sent data to ${name}`, items };
  return { text: `${me} exchanged data with ${name}`, items }; // the beginning is not in the recording
}

function startEvents(places, me) {
  const ranked = [...places].sort((a, b) => Boolean(a.kind) - Boolean(b.kind) || b.bytes - a.bytes);
  // A rest of one would not save any space.
  const count = ranked.length <= MAX_STARTS + 1 ? ranked.length : MAX_STARTS;
  const events = ranked.slice(0, count).map(place => ({
    kind: 'start', sure: place.level, ...startOf(place, me),
  }));
  const rest = ranked.slice(count);
  if (rest.length) {
    const items = rest.flatMap(place => place.items).sort((a, b) => a.index - b.index);
    events.push({ kind: 'rest', sure: 'Sure', text: `${me} exchanged data with ${rest.length} more sites and devices`, items });
  }
  return events;
}

/* ---------- large transfers ---------- */
function transferEvents(place, me) {
  if (place.kind) return [];
  return [false, true].flatMap(out => {
    const parts = [];
    for (const item of place.items) {
      if (item.out !== out) continue;
      const part = parts.at(-1);
      if (!part || item.row.time - part.at(-1).row.time > PAUSE) parts.push([item]);
      else part.push(item);
    }
    const large = parts.filter(part => sizeOf(part) >= LARGE);
    if (large.length === 0) return [];
    const items = large.flat();
    const size = formatBytes(sizeOf(items));
    // The amount can be counted. What it was is hidden, and a steady flow is just one sign.
    if (!place.isProgram && large.some(isSteady)) {
      const [what, guess] = out ? [`upload to ${place.name}`, 'a file or a call'] : [`download from ${place.name}`, 'a video or a file'];
      return { kind: out ? 'upload' : 'download', sure: 'Guess', text: `A large, steady ${what}, ${size}. It could be ${guess}`, items, place };
    }
    return {
      kind: out ? 'upload' : 'download', sure: place.level, items, place,
      text: out ? `${me} sent ${size} to ${place.name}` : `${me} received ${size} from ${place.name}`,
    };
  });
}

const sizeOf = items => items.reduce((sum, { source }) => sum + source.length, 0);

function isSteady(items) {
  const start = items[0].row.time;
  const duration = items.at(-1).row.time - start;
  if (duration < STEADY_TIME) return false;
  const busy = new Set(items.map(({ row }) => Math.floor(row.time - start)));
  return busy.size >= duration * STEADY_SHARE;
}

/* ---------- connections on a timer ---------- */
function repeatEvents(place, me) {
  if (place.kind) return [];
  const byPort = new Map();
  const seen = new Map(); // connection → its first packet and all of its packets
  for (const item of place.items) {
    const c = item.source.connection;
    if (!c || item.source.dns) continue;
    if (!seen.has(c)) {
      const key = `${c.protocol} ${c.server.port} ${item.out}`;
      if (!byPort.has(key)) byPort.set(key, []);
      seen.set(c, []);
      byPort.get(key).push(c);
    }
    seen.get(c).push(item);
  }
  return [...byPort.values()].flatMap(connections => {
    if (connections.length < MIN_REPEATS) return [];
    const starts = connections.map(c => seen.get(c)[0].row.time);
    const gaps = starts.slice(1).map((time, i) => time - starts[i]);
    const interval = middleValue(gaps);
    if (interval < MIN_INTERVAL || !isRegular(gaps)) return [];
    const sameSize = isRegular(connections.map(c => c.bytes));
    const items = connections.flatMap(c => seen.get(c)).sort((a, b) => a.index - b.index);
    const [who, whom] = items[0].out ? [me, place.name] : [place.name, 'this computer'];
    return {
      kind: 'repeat', sure: weakest(bySigns(1 + sameSize), place.level), items, place,
      text: `${who} contacted ${whom} about every ${Math.round(interval)} seconds, which looks automatic`,
    };
  });
}

/* ---------- findings ---------- */
// The server's answer to the request in this packet.
function answerTo(item, place) {
  const next = place.items.find(({ index, out, source }) =>
    index > item.index && out !== item.out && source.connection === item.source.connection && source.http?.status);
  return next?.source.http.status ?? null;
}

function passwordEvent(problem, items, place, who) {
  const { user, certain } = problem.signs;
  const accepted = items.some(item => {
    const status = answerTo(item, place);
    return status >= 200 && status < 400;
  });
  // Two signs for a sign-in: a user name next to the password, and no error as the answer.
  if (user && accepted) return { sure: 'Likely', text: `${who} signed in to ${place.name} without encryption` };
  // A form field is recognised by its name, that is one sign. A user name next to it is another.
  return { sure: certain ? 'Sure' : bySigns(1 + user), text: `${who} sent a password to ${place.name} without encryption` };
}

function findingEvent(problem, find, me) {
  const items = problem.packets.map(p => find.item.get(p)).filter(Boolean).sort((a, b) => a.index - b.index);
  if (items.length === 0) return []; // traffic between two other devices
  const [first] = items;
  const place = find.place.get(first);
  const who = first.out ? me : place.name;
  const names = () => new Set(items.flatMap(({ source }) => source.dns.questions.map(q => q.name.toLowerCase()))).size;
  const ports = () => new Set(items.map(({ source }) => source.dstPort)).size;
  const event = {
    password: () => passwordEvent(problem, items, place, who),
    portscan: () => ({ sure: 'Sure', text: `${who} tried ${ports()} ports of ${first.out ? place.name : 'this computer'}` }),
    dns: () => ({ sure: 'Sure', text: `${who} looked up ${names()} long, random-looking names` }),
    nohttps: () => ({ sure: 'Sure', text: `${who} opened a page on ${first.out ? place.name : 'this computer'} without encryption` }),
  }[problem.kind]();
  return [{ ...event, kind: problem.kind, items, place }];
}

/* ---------- joining similar events ---------- */
const TOGETHER = {
  password: (me, n) => `${me} sent passwords to ${n} sites without encryption`,
  portscan: (me, n) => `Many ports were tried in ${n} scans`,
  dns: (me, n) => `${me} looked up long, random-looking names under ${n} domains`,
  nohttps: (me, n) => `${me} opened pages on ${n} sites without encryption`,
  download: (me, n, size) => `${me} received ${size} from ${n} sites and devices`,
  upload: (me, n, size) => `${me} sent ${size} to ${n} sites and devices`,
  repeat: (me, n) => `${n} connections were repeated at regular times, which looks automatic`,
};

function join(events, max, me) {
  const byKind = new Map();
  for (const event of events) byKind.set(event.kind, [...byKind.get(event.kind) ?? [], event]);
  return [...byKind].flatMap(([kind, same]) => {
    if (same.length <= max || !TOGETHER[kind]) return same;
    const items = [...new Set(same.flatMap(event => event.items))].sort((a, b) => a.index - b.index);
    // Amounts can be counted, whatever the single transfers were.
    const counted = kind === 'download' || kind === 'upload';
    return {
      kind, items, sure: counted ? 'Sure' : weakest(...same.map(event => event.sure)),
      text: TOGETHER[kind](me, same.length, formatBytes(sizeOf(items))),
    };
  });
}

/* ---------- everything together ---------- */
// map comes from buildMap. sources are the decoded packets in the same order as map.packets.
export function buildStory({ nodes, packets }, sources, problems, { loopback, selfNamed }) {
  const me = loopback ? 'A program on this computer' : 'This computer';
  const lookups = collectLookups(packets, sources);
  const places = [...collectPlaces(packets, sources).values()];
  const find = { item: new Map(), place: new Map() };
  for (const place of places) {
    const { kind } = nodes[place.node];
    place.kind = kind === 'router' || kind === 'nearby' ? kind : null;
    place.isProgram = kind === 'program' || loopback;
    place.isSelfNamed = selfNamed.has(place.name); // the device tells this name in its own packets
    place.level = nameLevel(place, lookups);
    for (const item of place.items) {
      find.item.set(item.source, item);
      find.place.set(item, place);
    }
  }

  const starts = startEvents(places, me);
  const others = [
    ...problems.flatMap(problem => findingEvent(problem, find, me)),
    ...places.flatMap(place => [...transferEvents(place, me), ...repeatEvents(place, me)]),
  ];
  let events = [...starts, ...join(others, 2, me)];
  if (events.length > MAX_EVENTS) events = [...starts, ...join(others, 1, me)];

  // At the same moment the connection comes first, then what happened in it.
  return events
    .map(({ text, sure, items }) => ({
      at: items[0].row.time, text, sure, basis: basisOf(items),
      node: find.place.get(items[0]).node, packets: items.map(item => item.index),
    }))
    .sort((a, b) => a.at - b.at);
}
