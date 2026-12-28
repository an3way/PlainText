// Downloads the public lists of the IEEE and writes the short version that the site uses.
// Run it now and then:  node tools/update-makers.mjs
import { writeFileSync } from 'node:fs';

const SOURCE = 'https://standards-oui.ieee.org/';
const LISTS = ['oui/oui.csv', 'oui28/mam.csv', 'oui36/oui36.csv', 'iab/iab.csv']; // big, medium, small and old small blocks

// "MA-L,080027,PCS Systemtechnik GmbH,address". A name with commas is in quotes.
const LINE = /^(?:MA-[LMS]|IAB),([0-9A-F]+),(?:"((?:[^"]|"")*)"|([^,]*)),/;

// Some names were written for a web page, with "&amp;" instead of "&".
const CODES = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ' };
const decode = text => text
  .replace(/&#(\d{1,6});/g, (_, code) => String.fromCodePoint(Number(code)))
  .replace(/&([a-z]+);/gi, (all, word) => CODES[word.toLowerCase()] ?? all);

const ENDING = /[\s,.]+(co|corp|corporation|inc|incorporated|ltd|limited|llc|gmbh|company|co\.? ?,? ?ltd|ltda|s\.?a|ag|b\.?v|pty ltd)\.?$/i;
function shorten(name) {
  let short = decode(name.replaceAll('""', '"')).replace(/\s+/g, ' ').trim();
  while (ENDING.test(short) && short.replace(ENDING, '').length > 2) short = short.replace(ENDING, '');
  return short;
}

const owners = new Map(); // start of the address → names, very old entries can have several
for (const list of LISTS) {
  const response = await fetch(SOURCE + list);
  if (!response.ok) throw new Error(`${list}: status ${response.status}`);
  for (const line of (await response.text()).split(/\r?\n/)) {
    const match = LINE.exec(line);
    if (!match) continue;
    const name = shorten(match[2] ?? match[3]);
    // These blocks are divided further, or the owner wants to stay unknown.
    if (!name || name === 'IEEE Registration Authority' || name === 'Private') continue;
    const start = match[1].toLowerCase();
    owners.set(start, (owners.get(start) ?? new Set()).add(name));
  }
}
if (owners.size < 40000) throw new Error(`Only ${owners.size} entries, the format may have changed.`);

const starts = new Map(); // name → all its blocks, so every name is written once
for (const [start, names] of owners) {
  const name = [...names].join(' or ');
  starts.set(name, [...starts.get(name) ?? [], start]);
}
const lines = [...starts].sort(([a], [b]) => a < b ? -1 : 1).map(([name, list]) => `${name}\t${list.sort().join(' ')}`);
const date = new Date().toISOString().slice(0, 10);
writeFileSync(new URL('../vendor/ieee/makers.txt', import.meta.url), [
  '# Makers of network cards by the start of the MAC address, shortened.',
  `# Source: IEEE Registration Authority, ${SOURCE}`,
  `# Downloaded: ${date}`, ...lines, '',
].join('\n'));
console.log(`${owners.size} entries, ${starts.size} makers`);
