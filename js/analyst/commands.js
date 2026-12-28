// Writes the Wireshark filter that finds the same packets, so everybody can check this site.
// Names and addresses come from the recording. Only harmless characters may enter a command.
const MAX_PAIRS = 4;
const MAX_PORTS = 8;

export const isSafeAddress = text => /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*)$/.test(text ?? '');
export const isSafeName = text => /^[a-z0-9]([a-z0-9._-]{0,250}[a-z0-9])?$/i.test(text ?? '');

const addressField = address => address.includes(':') ? 'ipv6.addr' : 'ip.addr';

// extra narrows it down, for example to requests. It is written by us and not taken from the recording.
export function filterFor(packets, extra = null) {
  const pairs = new Map(); // two addresses → ports by protocol
  const claims = new Set(); // addresses that ARP messages speak about
  for (const p of packets) {
    if (p.arp) {
      claims.add(p.arp.address);
      continue;
    }
    if (!isSafeAddress(p.src) || !isSafeAddress(p.dst)) return null;
    const key = [p.src, p.dst].sort().join(' ');
    if (!pairs.has(key)) pairs.set(key, new Map());
    const ports = pairs.get(key);
    const protocol = p.connection ? p.protocol.toLowerCase() : 'other';
    if (!ports.has(protocol)) ports.set(protocol, new Set());
    if (p.connection) ports.get(protocol).add(p.connection.server.port);
  }
  if (pairs.size + claims.size > MAX_PAIRS) return null;
  const parts = [...pairs].map(([key, protocols]) => {
    const both = key.split(' ').map(address => `${addressField(address)} == ${address}`).join(' && ');
    const [[protocol, ports] = []] = protocols;
    if (protocols.size !== 1 || protocol === 'other' || ports.size > MAX_PORTS) return both;
    const list = [...ports].sort((a, b) => a - b);
    return `${both} && ${protocol}.port ${list.length === 1 ? `== ${list[0]}` : `in {${list.join(', ')}}`}`;
  });
  if (!extra) parts.push(...[...claims].map(address => `arp.src.proto_ipv4 == ${address}`));
  const where = parts.length > 1 ? `(${parts.map(part => `(${part})`).join(' || ')})` : parts[0];
  return [where, extra && (where ? `(${extra})` : extra)].filter(Boolean).join(' && ') || null;
}

// No character inside a filter can end the quotes, so the shell takes it as one piece.
export const commandFor = filter => filter && !/['\\\r\n]/.test(filter) ? `tshark -r capture.pcap -Y '${filter}'` : null;
