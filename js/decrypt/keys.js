// Reads the key file that browsers write for their own connections (SSLKEYLOGFILE).
// The keys stay in the memory of this tab. With them everybody can read the recording.
const LINE = /^([A-Z0-9_]{1,60}) ([0-9a-f]{64}) ([0-9a-f]{64,128})\s*$/i;

// Returns a Map: random number of the client → { label: secret }.
export function readKeys(text) {
  const keys = new Map();
  for (const line of text.split('\n')) {
    const match = LINE.exec(line);
    if (!match) continue;
    const random = match[2].toLowerCase();
    if (!keys.has(random)) keys.set(random, {});
    keys.get(random)[match[1].toUpperCase()] = Uint8Array.from(match[3].match(/../g), pair => parseInt(pair, 16));
  }
  return keys;
}
