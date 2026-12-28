// The filter of the packet list: "host:shop.test proto:http port:80 ip:10.0.0.2", or any text.
const KEYS = {
  ip: (row, value) => [row.src, row.dst].some(address => address === value || (value.endsWith('.') && address?.startsWith(value))),
  port: (row, value) => [row.srcPort, row.dstPort].includes(Number(value)),
  proto: (row, value) => [row.type, row.protocol].some(name => name?.toLowerCase() === value),
  host: (row, value) => [row.from, row.to, row.info].some(text => text?.toLowerCase().includes(value)),
};

// Returns a function that takes { from, to, type, info, src, dst, srcPort, dstPort, protocol }.
export function readFilter(text) {
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  const tests = [];
  const rest = [];
  for (const word of words) {
    const [, key, value] = /^(ip|port|proto|host):(.+)$/.exec(word) ?? [];
    if (key) tests.push(row => KEYS[key](row, value));
    else rest.push(word);
  }
  const free = rest.join(' ');
  if (free) tests.push(row => `${row.from} ${row.to} ${row.type} ${row.info}`.toLowerCase().includes(free));
  return row => tests.every(test => test(row));
}
