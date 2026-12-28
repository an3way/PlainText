// Turns decoded packets into what the page shows: devices, flying packets and short texts.
import { commandFor, filterFor } from './analyst/commands.js';
import { describeMac } from './makers.js';
import { collectDeviceNames } from './names.js';
import { isGroupAddress, isPrivate } from './parse/connections.js';
import { buildProfiles, giveAdvice } from './profile.js';
import { buildStory } from './story.js';

const MAX_SITES = 10; // more would be hard to read, the rest goes into one group

/* ---------- names ---------- */
// The first half of an IPv6 address is the network. Two equal halves mean the same home network.
function networkOf(address) {
  if (!address.includes(':')) return null;
  const [start, end] = address.split('::');
  const left = start ? start.split(':') : [];
  const right = end ? end.split(':') : [];
  const missing = end === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  return [...left, ...Array(missing).fill('0'), ...right].slice(0, 4).join(':');
}

// Remembers which name was looked up for which address.
function rememberNames(names, dns) {
  if (!dns.response || dns.kind !== 'DNS') return; // names of devices nearby are read in names.js
  for (const record of [...dns.answers, ...dns.additional]) {
    if ((record.type !== 'A' && record.type !== 'AAAA') || !record.value) continue;
    // Keep the name that was asked for, not the internal names of the hosting company.
    names.set(record.value, dns.questions.length ? dns.questions[0].name : record.name);
  }
}

/* ---------- network cards ---------- */
// Finds the MAC address of each local device. Packets from the internet carry the MAC address
// of the router, because it is only valid until the next device.
function collectMacs(packets, isLocal) {
  const macs = new Map(); // address → its MAC addresses
  const routers = new Set(); // MAC addresses that pass on packets of others
  const note = (address, mac) => {
    if (!address || !mac || isGroupAddress(address)) return;
    if (!isLocal(address)) routers.add(mac);
    else macs.set(address, (macs.get(address) ?? new Set()).add(mac));
  };
  for (const p of packets) {
    note(p.src, p.srcMac);
    note(p.dst, p.dstMac);
    if (p.arp && p.arp.address !== '0.0.0.0') note(p.arp.address, p.arp.mac);
  }
  const macOf = (addresses, isRouter = false) => {
    const found = new Set(addresses.flatMap(address => [...macs.get(address) ?? []]));
    const [mac] = found;
    // Several addresses, or one that belongs to the router, would make it a guess.
    return found.size === 1 && (isRouter || !routers.has(mac)) ? mac : null;
  };
  // A device often has several addresses, for example IPv4 and IPv6.
  const addressesOf = mac => [...macs].filter(([, cards]) => cards.size === 1 && cards.has(mac)).map(([address]) => address);
  return { macOf, addressesOf };
}

/* ---------- short texts ---------- */
function dnsText({ response, failed, questions, answers }) {
  if (!questions.length) return response ? 'Tells its name to devices nearby' : 'Name lookup';
  const { name, type } = questions[0];
  const isAddress = type === 'A' || type === 'AAAA';
  if (!response) return isAddress ? `Where is ${name}?` : `Asks about ${name} (${type})`;
  if (failed) return `No answer for ${name}`;
  const found = answers.find(a => a.type === type && a.value);
  return found && isAddress ? `${name} is at ${found.value}` : `Answer about ${name} (${type})`;
}

function httpText({ method, path, status }) {
  if (status) return `Answer ${status}, readable`;
  // The part after "?" can hold passwords, so it is not shown here.
  const [page, query] = path.split('?');
  return `${method} ${page}${query === undefined ? '' : '?…'}`;
}

const DHCP_TEXTS = {
  discover: 'Joins the network and asks for an address', request: 'Asks for an address in the network',
  offer: 'Offers an address', ack: 'Hands out an address',
};

function describe(p) {
  const c = p.connection;
  if (p.dhcp) return ['DHCP', DHCP_TEXTS[p.dhcp.type] ?? 'Message about an address in the network'];
  if (p.netbios) return ['NetBIOS', 'Tells its name to devices nearby'];
  if (p.ssdp) return ['SSDP', p.ssdp.announces ? 'Announces itself to devices nearby' : 'Looks for devices nearby'];
  if (p.dns) return [p.dns.kind, dnsText(p.dns)];
  if (p.protocol === 'TCP' && c) {
    if (p.http) return ['HTTP', httpText(p.http)];
    if (p.syn) return ['TCP', p.ack ? 'Agrees to connect' : `Asks to connect to port ${p.dstPort}`];
    if (p.rst) return ['TCP', 'Refuses or breaks the connection'];
    if (p.size === 0) return ['TCP', p.fin ? 'Ends the connection' : 'Confirms what has arrived'];
    if (p.hello) return ['TLS', c.serverName ? `Hello to ${c.serverName}, then encryption starts` : 'Hello, then encryption starts'];
    if (c.tls) return ['TLS', 'Encrypted data'];
    if (c.http) return ['HTTP', `Readable data, ${p.size} bytes`];
    return ['TCP', `Data, ${p.size} bytes`];
  }
  if (p.protocol === 'UDP' && c) {
    if (c.quic || c.server.port === 443) return ['QUIC', c.quic && c.serverName ? `Encrypted data, ${c.serverName}` : 'Encrypted data'];
    return ['UDP', `Data, ${p.size} bytes`];
  }
  if (p.arp) {
    const { asks, address, target, mac } = p.arp;
    return ['ARP', asks && target !== address ? `Who has the address ${target}?` : `${address} is at ${mac}`];
  }
  if (p.protocol === 'ARP') return ['ARP', 'Looks for a device in the local network'];
  if (p.protocol.startsWith('ICMP')) return [p.protocol, 'Network check or error message'];
  return [p.protocol, 'Other traffic'];
}

/* ---------- devices ---------- */
function aboutNode({ kind, tls, http, names, nameFrom, mayHide }) {
  if (kind === 'router') return 'Answers DNS lookups in your network, so it is probably the router. DNS is the phone book that turns a site name into an address.';
  if (kind === 'program') return 'A program on this computer. The port number shows which program the traffic is for.';
  if (kind === 'nearby') return 'Messages to every device in the local network, for example to find a printer or a TV.';
  const parts = [];
  if (kind === 'device') parts.push('A device in the same local network.');
  if (http) parts.push('Some traffic had no encryption, so others on the network could read it.');
  else if (tls) parts.push('Uses encryption. An observer sees the name and how much data moved, but not the content.');
  else parts.push('We could not tell whether this traffic was encrypted.');
  if (names.has('DNS')) parts.push('The name comes from a DNS answer. Several sites can share one address, so it may be a different one.');
  if (nameFrom === 'certificate') parts.push('The name comes from the certificate of the server. One certificate can be used for several sites.');
  if (mayHide) parts.push('The browser sent a field for encrypted names (ECH), so the real name may be hidden. Browsers often send this field empty, too.');
  return parts.join(' ');
}

// Places devices around the computer. With many of them every second one stands further out.
function positions(count) {
  if (count === 1) return [[-6.8, -1.6]]; // side by side, with room for what flies between them
  return Array.from({ length: count }, (_, i) => {
    const angle = i / count * 2 * Math.PI - Math.PI * 0.75;
    const [width, depth] = count <= 8 ? [6, 4.9] : i % 2 ? [7.8, 6.4] : [5.2, 4.3];
    return [Math.cos(angle) * width, Math.sin(angle) * depth];
  });
}

/* ---------- findings ---------- */
const COLORS = { password: '#ff5a6a', portscan: '#ff8f6b', dns: '#ffc46b', nohttps: '#c99aff', arp: '#ff6fb0', weak: '#e6d06b', upload: '#6bd5ff', beacon: '#7fe0b0' };

/* ---------- everything together ---------- */
export function buildMap({ packets, own, loopback, makers = null }, problems = []) {
  const ownSet = new Set(own);
  const ownNetworks = new Set(own.map(networkOf).filter(Boolean));
  const isLocal = address => isPrivate(address) || ownNetworks.has(networkOf(address));

  const { macOf, addressesOf } = collectMacs(packets, isLocal);
  const deviceNames = collectDeviceNames(packets);
  const cardOf = (addresses, isRouter = false) => {
    const mac = macOf([...addresses], isRouter);
    return { mac, maker: describeMac(mac, makers) };
  };

  // First pass: learn names and who answers DNS, because they are needed for earlier packets too.
  const names = new Map();
  const resolvers = new Set();
  const siteNames = new Map(); // address → names seen in connections to it, and where
  for (const p of packets) {
    const siteName = p.connection && (p.connection.serverName || p.connection.host);
    if (siteName) {
      const { address } = p.connection.server;
      if (!siteNames.has(address)) siteNames.set(address, new Map());
      if (siteName !== address) siteNames.get(address).set(siteName, p.connection.serverName ? p.connection.nameFrom : 'HTTP');
    }
    if (p.connection && p.connection.dnsName === undefined) {
      p.connection.dnsName = names.get(p.connection.server.address);
    }
    if (!p.dns) continue;
    rememberNames(names, p.dns);
    if (p.dns.kind === 'DNS' && p.dns.response) resolvers.add(p.src);
  }

  const places = new Map();
  function placeFor(id, name, kind, more = {}) {
    if (!places.has(id)) {
      places.set(id, { name, kind, ...more, addresses: new Set(), names: new Set(), packets: 0, bytes: 0, tls: false, http: false });
    }
    return places.get(id);
  }

  // At home one network card is one device, so its name fits all of its traffic.
  // On the internet many sites can share an address, there it would be a guess.
  const devices = new Map(); // address → its place
  function deviceAt(address) {
    if (!devices.has(address)) {
      const mac = macOf([address]);
      const addresses = mac ? addressesOf(mac) : [address];
      const about = deviceNames(addresses, mac);
      const sources = new Map(addresses.flatMap(a => [...siteNames.get(a) ?? []]));
      const sites = [...sources.keys()];
      let { name, nameFrom } = about;
      if (!name && sites.length === 1) [name, nameFrom] = [sites[0], sources.get(sites[0])];
      const looked = addresses.map(a => names.get(a)).find(Boolean);
      if (!name && looked) [name, nameFrom] = [looked, 'DNS'];
      name ??= addresses.find(a => !a.includes(':')) ?? address;
      const place = placeFor(`device ${mac ?? address}`, name, 'device', {
        nameFrom, model: about.model, modelFrom: about.modelFrom, sites: sites.filter(site => site !== name),
      });
      if (nameFrom === 'DNS') place.names.add('DNS');
      devices.set(address, place);
    }
    return devices.get(address);
  }

  function findPlace(p, address) {
    const c = p.connection;
    if (isGroupAddress(address)) return placeFor('nearby', 'Everyone nearby', 'nearby');
    if (loopback) {
      if (!c) return null;
      return placeFor(`port ${c.protocol} ${c.server.port}`, `Port ${c.server.port} (${c.protocol})`, 'program');
    }
    if (resolvers.has(address) && isLocal(address)) {
      if (places.has('router')) return places.get('router');
      const { name: deviceName, ...about } = deviceNames([address], macOf([address], true));
      return placeFor('router', 'Router', 'router', { deviceName, ...about });
    }
    if (isLocal(address)) return deviceAt(address);
    const toServer = c && c.server.address === address;
    const seen = toServer && (c.serverName || c.host);
    const direct = seen !== address && seen;
    const looked = (toServer && c.dnsName) || names.get(address);
    const name = direct || looked || address;
    const nameFrom = direct ? (c.serverName ? c.nameFrom : 'HTTP') : looked ? 'DNS' : null;
    const place = placeFor(`name ${name}`, name, 'server', { nameFrom });
    if (c?.hello?.mayHideName) place.mayHide = true;
    if (!direct && looked) place.names.add('DNS');
    return place;
  }

  // The place of a network card, also if it claims addresses of others.
  const ownCards = new Set(packets.filter(p => p.src && ownSet.has(p.src)).map(p => p.srcMac));
  function placeOfCard(mac, address) {
    const [known] = addressesOf(mac);
    if (known || macOf([address]) === mac) return resolvers.has(known ?? address) ? findPlace({}, known ?? address) : deviceAt(known ?? address);
    if (!problems.some(problem => problem.mac === mac)) return deviceAt(address); // the one whose address is claimed
    return placeFor(`device ${mac}`, `Unknown device ${mac.slice(-5)}`, 'device', { card: mac });
  }

  // Second pass: find the other side of every packet.
  const start = packets.reduce((min, p) => p.seconds === null ? min : Math.min(min, p.seconds + p.nanos / 1e9), Infinity);
  const problemOf = new Map(); // packet → key of its finding
  problems.forEach((problem, i) => {
    for (const p of problem.packets) if (!problemOf.has(p)) problemOf.set(p, 'f' + i);
  });
  // Devices that lead the traffic of others through themselves.
  const suspects = new Map();
  for (const { kind, mac, address } of problems) {
    if (kind !== 'arp' || ownCards.has(mac)) continue;
    suspects.set(mac, placeOfCard(mac, address));
    Object.assign(suspects.get(mac), { bad: true, card: mac });
  }
  const rows = packets.map(p => {
    const [type, info] = describe(p);
    const time = p.seconds === null ? 0 : p.seconds + p.nanos / 1e9 - start;
    let outgoing = ownSet.has(p.src);
    let place = null;
    if (p.src) {
      if (loopback && p.connection && !isGroupAddress(p.dst)) {
        const { client } = p.connection;
        outgoing = p.src === client.address && p.srcPort === client.port;
        place = findPlace(p, p.dst);
      } else if (outgoing) place = findPlace(p, p.dst);
      else if (ownSet.has(p.dst) || isGroupAddress(p.dst)) place = findPlace(p, p.src);
    } else if (p.arp && p.arp.address !== '0.0.0.0' && !ownCards.has(p.arp.mac) && !ownSet.has(p.arp.address)) {
      place = placeOfCard(p.arp.mac, p.arp.address); // only who speaks, because a question can be about nobody
    }
    if (place) {
      place.packets++;
      place.bytes += p.length;
      if (!loopback && (!p.arp || addressesOf(p.arp.mac).includes(p.arp.address))) place.addresses.add(p.arp ? p.arp.address : outgoing ? p.dst : p.src);
      if (type === 'TLS' || type === 'QUIC') place.tls = true;
      if (type === 'HTTP') place.http = true;
    }
    const finding = problemOf.get(p);
    if (finding && place && (!p.arp || suspects.get(p.arp.mac) === place)) place.bad = true;
    const via = place && suspects.get(outgoing ? p.dstMac : p.srcMac);
    return { packet: p, via: via && via !== place && !p.arp ? via : null, finding, time, type, info, place, outgoing, src: p.src ?? p.srcMac ?? 'unknown', dst: p.dst ?? p.dstMac ?? 'unknown' };
  });

  const ranked = [...places.values()].sort((a, b) =>
    Boolean(b.bad) - Boolean(a.bad) || (b.kind === 'router') - (a.kind === 'router') || b.bytes - a.bytes);
  // A group of one would not save any space.
  const shownCount = ranked.length <= MAX_SITES + 1 ? ranked.length : MAX_SITES;
  const shown = ranked.slice(0, shownCount);
  const rest = ranked.slice(shownCount);

  const ownAbout = loopback ? {} : deviceNames(own, macOf(own));
  const nodes = {
    you: {
      name: 'This computer', ip: own.join(', ') || 'unknown address', pos: [0, 0], kind: 'laptop', ...cardOf(own),
      deviceName: ownAbout.name, nameFrom: ownAbout.nameFrom, model: ownAbout.model, modelFrom: ownAbout.modelFrom,
      about: loopback ? 'Programs on this computer talked to each other here. Nothing in this recording left the computer.'
        : 'Probably the computer that made this recording. We guess it from the traffic.',
    },
  };
  const between = new Set(rows.map(row => row.via));
  const spots = positions(shown.length + (rest.length ? 1 : 0));
  const keys = new Map(); // keys are our own, so a name from a packet can never clash with them
  shown.forEach((place, i) => {
    keys.set(place, 'n' + i);
    nodes['n' + i] = {
      name: place.name,
      deviceName: place.deviceName ?? null, nameFrom: place.nameFrom ?? null, model: place.model ?? null, modelFrom: place.modelFrom ?? null, sites: place.sites ?? [],
      ip: shorten([...place.addresses].sort((a, b) => a.includes(':') - b.includes(':')), 3) || 'inside this computer',
      pos: spots[i], kind: place.kind, bytes: place.bytes, bad: place.bad,
      about: aboutNode(place) + (between.has(place) ? ' Traffic of others goes through this device.' : ''),
      lock: place.http ? 'open' : place.tls ? 'closed' : null,
      ...place.card ? { mac: place.card, maker: describeMac(place.card, makers) } : cardOf(place.kind === 'device' || place.kind === 'router' ? place.addresses : [], place.kind === 'router'),
    };
  });
  if (rest.length) {
    for (const place of rest) keys.set(place, 'others');
    nodes.others = {
      name: `${rest.length} others`, ip: 'Several addresses', pos: spots.at(-1), kind: 'group', bad: rest.some(place => place.bad),
      bytes: rest.reduce((sum, place) => sum + place.bytes, 0),
      about: `The connections with less traffic: ${shorten(rest.map(place => place.name), 12)}.`,
    };
  }

  rows.sort((a, b) => a.time - b.time);
  const label = (address, place) =>
    ownSet.has(address) ? nodes.you.name : isGroupAddress(address) ? 'Everyone nearby' : place ? place.name : address;
  const result = rows.map(({ packet: p, via, finding, time, type, info, place, outgoing, src, dst }) => {
    const key = place ? keys.get(place) : null;
    let fromName = label(src, place);
    let toName = label(dst, place);
    if (loopback && place) [fromName, toName] = outgoing ? [nodes.you.name, place.name] : [place.name, nodes.you.name];
    const more = via ? { via: keys.get(via) } : {}; // the device in the middle
    return {
      time, type, info, finding, fromName, toName, from: outgoing ? 'you' : key, to: outgoing ? key : 'you', ...more,
      src: p.src, dst: p.dst, srcPort: p.srcPort, dstPort: p.dstPort, protocol: p.protocol, length: p.length,
    };
  });

  const rowOf = new Map(rows.map(row => [row.packet, row]));
  const findings = {};
  problems.forEach(({ packets: involved, kind, signs, ...texts }, i) => {
    const involvedRows = involved.map(p => rowOf.get(p));
    const node = involvedRows.find(row => row.place);
    findings['f' + i] = {
      ...texts, kind, color: COLORS[kind], filter: filterFor(involved, texts.filter), command: commandFor(filterFor(involved, texts.filter)),
      at: involvedRows.reduce((min, row) => Math.min(min, row.time), Infinity),
      node: suspects.has(texts.mac) ? keys.get(suspects.get(texts.mac)) : node ? keys.get(node.place) : 'you',
    };
  });
  // The story needs the decoded packets. They can hold passwords, so they are not returned to the page.
  const sources = rows.map(row => row.packet);
  const selfNamed = new Set([...places.values()].filter(place => place.nameFrom && place.nameFrom !== 'DNS').map(place => place.name));
  const story = buildStory({ nodes, packets: result }, sources, problems, { loopback, selfNamed });
  for (const event of story) {
    event.filter = filterFor(event.packets.map(i => sources[i]));
    event.command = commandFor(event.filter);
  }
  const profiles = loopback ? [] : buildProfiles({ nodes, packets: result }, sources);
  // For the other tables: when a packet was sent and between whom. This stays in the worker.
  const place = p => {
    const { time, from, to, fromName, toName } = result[indexOf.get(p)] ?? { time: 0, fromName: 'unknown', toName: 'unknown' };
    return { time, from: fromName, to: toName, node: (from === 'you' ? to : from) ?? null };
  };
  const indexOf = new Map(sources.map((p, i) => [p, i]));
  return { place, nodes, packets: result, findings, story, profiles, advice: giveAdvice(profiles, problems.map(problem => problem.kind)) };
}

function shorten(list, max) {
  return list.slice(0, max).join(', ') + (list.length > max ? ` and ${list.length - max} more` : '');
}
