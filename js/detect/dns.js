// Finds many long, random-looking names under one domain.
// Malware can hide data in such names, because DNS is allowed almost everywhere.
import { isSafeName } from '../analyst/commands.js';

const MIN_NAMES = 10;
const MIN_LENGTH = 20;
const MAX_SHOWN = 3;

// Under endings such as "co.uk" people register the third part, not the second.
const SHARED_ENDING = /^(co|com|org|net|gov|ac|edu)\.[a-z]{2}$/;

function splitName(name) {
  const labels = name.toLowerCase().split('.');
  const size = SHARED_ENDING.test(labels.slice(-2).join('.')) ? 3 : 2;
  return { domain: labels.slice(-size).join('.'), sub: labels.slice(0, -size) };
}

// Words have vowels between the consonants and few digits. Hidden data does not.
export function looksRandom(label) {
  if (label.length < MIN_LENGTH) return false;
  const digits = label.replace(/\D/g, '').length;
  const consonantsInARow = /[bcdfghjklmnpqrstvwxz]{5}/.test(label);
  const differentCharacters = new Set(label).size;
  return differentCharacters >= 8 && (digits >= 3 || consonantsInARow);
}

export function findStrangeDns({ packets }) {
  const domains = new Map();
  for (const p of packets) {
    if (p.dns?.kind !== 'DNS') continue;
    for (const { name } of p.dns.questions) {
      const { domain, sub } = splitName(name);
      if (domain.endsWith('.arpa') || !sub.some(looksRandom)) continue; // .arpa: address to name, always long
      if (!domains.has(domain)) domains.set(domain, { names: new Set(), packets: [] });
      domains.get(domain).names.add(name.toLowerCase());
      domains.get(domain).packets.push(p);
    }
  }

  return [...domains].filter(([, { names }]) => names.size >= MIN_NAMES).map(([domain, { names, packets: found }]) => ({
    kind: 'dns', filter: isSafeName(domain) ? `dns.qry.name contains "${domain}"` : null,
    title: 'Unusual DNS lookups, worth checking',
    short: 'Unusual DNS',
    proof: [[...names].slice(0, MAX_SHOWN).join('\n') + `\nand ${names.size - MAX_SHOWN} more`],
    what: `${names.size} long, random-looking names under ${domain} were looked up.`,
    why: 'Malware can hide data inside names like these. Some normal apps do it as well, so this is a clue and not proof.',
    fix: 'Find out which program made the requests before you block anything.',
    sure: 'Not sure. Content networks and antivirus programs also use names like these.',
    packets: found,
  }));
}
