// Finds one device trying many ports of another one.
// Only TCP is checked. Slow scans over a longer time are not found.

const MIN_PORTS = 15;
const WINDOW = 10; // seconds
const MAX_SHOWN = 5;

// Most ports of a normal device are closed, so a scan mostly fails.
// Programs that open many connections on purpose mostly succeed.
const MAX_OPEN_SHARE = 0.5;

const timeOf = p => p.seconds + p.nanos / 1e9;

// Keeps the attempts made while many ports were tried within the time window.
// A normal visit to the same device long before or after is not part of the scan.
function duringScan(attempts) {
  const inWindow = new Map(); // port → attempts
  const scan = [];
  let start = 0;
  let kept = 0; // everything before this place is already decided
  for (const [i, { time, port }] of attempts.entries()) {
    inWindow.set(port, (inWindow.get(port) ?? 0) + 1);
    for (; time - attempts[start].time > WINDOW; start++) {
      const old = attempts[start].port;
      if (inWindow.get(old) === 1) inWindow.delete(old);
      else inWindow.set(old, inWindow.get(old) - 1);
    }
    if (inWindow.size < MIN_PORTS) continue;
    for (let j = Math.max(start, kept); j <= i; j++) scan.push(attempts[j]);
    kept = i + 1;
  }
  return withoutVisits(scan);
}

// A visit just before or after the scan falls into the same time window. If the scan
// tried that port too, the visit is a repeat at the edge and can be left out.
function withoutVisits(scan) {
  const tries = new Map(); // port → attempts
  for (const { port } of scan) tries.set(port, (tries.get(port) ?? 0) + 1);
  const isRepeat = ({ port }) => tries.get(port) > 1 && tries.set(port, tries.get(port) - 1);
  let start = 0;
  let end = scan.length;
  while (start < end && isRepeat(scan[start])) start++;
  while (end > start && isRepeat(scan[end - 1])) end--;
  return scan.slice(start, end);
}

export function findPortScans({ packets, own }) {
  const pairs = new Map();
  for (const p of packets) {
    if (p.protocol !== 'TCP' || !p.syn || p.ack || p.seconds === null || !p.connection) continue;
    const key = `${p.src} ${p.dst}`;
    if (!pairs.has(key)) pairs.set(key, []);
    pairs.get(key).push({ packet: p, time: timeOf(p), port: p.dstPort, connection: p.connection });
  }

  const findings = [];
  for (const all of pairs.values()) {
    const attempts = duringScan(all.sort((a, b) => a.time - b.time));
    if (attempts.length === 0) continue;
    const ports = new Map(); // port → how it answered
    for (const { port, time, connection: c } of attempts) {
      const answer = c.synAck ? 'open' : c.refused ? 'closed' : 'no answer';
      if (!ports.has(port)) ports.set(port, { time, answer });
      else if (answer === 'open') ports.get(port).answer = answer;
    }
    const open = [...ports.values()].filter(p => p.answer === 'open').length;
    if (open / ports.size > MAX_OPEN_SHARE) continue;

    const { src, dst } = attempts[0].packet;
    const start = attempts[0].time;
    const duration = Math.max(0.1, attempts.at(-1).time - start).toFixed(1);
    const byThisComputer = own.includes(src);
    const lines = [...ports].slice(0, MAX_SHOWN).map(([port, { time, answer }]) => `+${(time - start).toFixed(2)}s  port ${port}: ${answer}`);
    if (ports.size > MAX_SHOWN) lines.push(`and ${ports.size - MAX_SHOWN} more`);
    findings.push({
      kind: 'portscan', filter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0',
      title: byThisComputer ? 'This computer checked another device for open ports'
        : own.includes(dst) ? 'A device checked this computer for open ports'
        : 'A device checked another one for open ports',
      short: 'Port scan',
      proof: [lines.join('\n')],
      what: `${src} tried ${ports.size} different ports of ${dst} in ${duration} seconds. ${open ? `${open} of them answered as open.` : 'None of them was open.'}`,
      why: 'Scanning is how people look for a way in. It can also be a harmless network tool, so find out who started it.',
      fix: byThisComputer
        ? 'If you did not start a scan yourself, find out which program did.'
        : 'Check whose device this is, for example in the device list of your router. If nobody recognises it, change the Wi-Fi password.',
      sure: 'Sure about the attempts, not about the reason. Normal network tools do the same.',
      packets: attempts.map(a => a.packet),
    });
  }
  return findings;
}
