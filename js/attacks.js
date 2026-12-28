// Works out how findings look on the map: a wall of doors for a port scan,
// and readable cards for data without encryption.
// No Three.js here, so it can be tested without a browser.

const SWEEP = 1.8;      // seconds a fast scan needs on the map, because 0.1 seconds would be invisible
const MAX_DOORS = 120;  // more would be too small to see
const ANSWER_TIME = 2;  // seconds in which an answer belongs to the scan
const CARD_GAP = 1;     // seconds between two cards on the same line, so they do not overlap
const MAX_CARDS = 200;
const MAX_TEXT = 20;

const shorten = text => text.length > MAX_TEXT ? text.slice(0, MAX_TEXT - 1) + '…' : text;

// One wall for each port scan: { node, at, doors: [{ port, open, time }] }, in the order they were tried.
export function portWalls({ packets, findings, speed }) {
  const walls = [];
  for (const [key, finding] of Object.entries(findings)) {
    if (finding.kind !== 'portscan') continue;
    const own = packets.filter(p => p.finding === key && p.dstPort !== undefined);
    if (!own.length) continue;
    const { src, dst, from, to, time: at } = own[0];
    const tried = own.filter(p => p.from === from);
    const end = tried.at(-1).time + ANSWER_TIME;
    const open = new Set(packets
      .filter(p => p.info === 'Agrees to connect' && p.src === dst && p.dst === src && p.time >= at && p.time <= end)
      .map(p => p.srcPort));

    const first = new Map(); // port → time of the first attempt
    for (const p of tried) if (!first.has(p.dstPort)) first.set(p.dstPort, p.time);
    let doors = [...first].map(([port, time]) => ({ port, time, open: open.has(port) }));
    if (doors.length > MAX_DOORS) {
      // Open ports always stay, the others are thinned out evenly.
      const step = doors.length / MAX_DOORS;
      let next = 0;
      doors = doors.filter((door, i) => {
        if (i < next) return door.open;
        next += step;
        return true;
      });
    }
    doors.forEach((door, i) => { door.time = Math.max(door.time, at + i / doors.length * SWEEP * speed); });
    walls.push({ node: to, at, color: finding.color, doors });
  }
  return walls;
}

// What an observer reads. Passwords are never written on a card.
function cardText(p, finding) {
  if (finding.kind === 'password') return p.time === finding.at ? 'password ••••••' : null;
  if (finding.kind === 'nohttps') return /^[A-Z]+ \//.test(p.info) ? shorten(p.info) : null;
  if (finding.kind === 'dns') {
    const name = /^Where is (.+)\?$/.exec(p.info);
    return name && shorten(name[1]);
  }
  return null;
}

// Cards that fly along the lines: { packet, text, color }.
export function flyingCards({ packets, findings, speed }) {
  const last = {};
  const cards = [];
  for (const packet of packets) {
    const finding = findings[packet.finding];
    const text = finding && cardText(packet, finding);
    if (!text) continue;
    const line = `${packet.from} ${packet.to}`;
    // The password is the most important card, so it never waits for another one.
    if (finding.kind !== 'password' && packet.time - last[line] < CARD_GAP * speed) continue;
    last[line] = packet.time;
    cards.push({ packet, text, color: finding.color });
    if (cards.length === MAX_CARDS) break;
  }
  return cards;
}
