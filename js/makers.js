// The start of a MAC address tells who made the network card, because the IEEE
// sells these numbers to companies. It does not tell who owns the device.

// Reads vendor/ieee/makers.txt: a name, a tab, then the starts of the addresses.
export function readMakers(text) {
  const makers = new Map();
  for (const line of text.split('\n')) {
    const [name, starts] = line.split('\t');
    if (!starts || line.startsWith('#')) continue;
    for (const start of starts.trim().split(' ')) makers.set(start, name);
  }
  return makers;
}

// Small companies share one big block, so the longest start has to be tried first.
const LENGTHS = [9, 7, 6];

// Returns the maker, a note why there is none, or null if nothing can be said.
export function describeMac(mac, makers) {
  if (!mac || !makers) return null;
  const first = parseInt(mac.slice(0, 2), 16);
  if (first & 1) return null; // the last bit marks a message to a group
  // The second to last bit means: not a number from the IEEE, chosen by the device itself.
  if (first & 2) return 'Random address, maker unknown';
  const digits = mac.replaceAll(':', '');
  for (const length of LENGTHS) {
    const maker = makers.get(digits.slice(0, length));
    if (maker) return maker;
  }
  return 'Maker not in the list';
}
