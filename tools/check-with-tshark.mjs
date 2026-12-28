// Compares this site with tshark. Prints only counts, so it can also be used on private recordings.
//   node tools/check-with-tshark.mjs recording.pcap [more.pcap ...]
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { buildTalks } from '../js/analyst/talks.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';
import { readCapture } from '../js/parse/capture.js';
import { analyze } from '../js/parse/connections.js';
import { openHandshakes } from '../js/parse/deep.js';

const TSHARK = process.env.TSHARK ?? (process.platform === 'win32' ? 'C:/Program Files/Wireshark/tshark.exe' : 'tshark');
const tshark = (...args) => execFileSync(TSHARK, args, { maxBuffer: 1e9, stdio: ['ignore', 'pipe', 'ignore'] }).toString();

for (const path of process.argv.slice(2)) {
  const data = readFileSync(path);
  const traffic = analyze(readCapture(data.buffer.slice(data.byteOffset, data.byteOffset + data.length)).packets);
  await openHandshakes(traffic.connections);
  const problems = findProblems(traffic);
  const map = buildMap(traffic, problems);
  const numberOf = new Map(traffic.packets.map((p, i) => [p, i + 1])); // tshark counts from 1
  const sorted = traffic.packets.map(p => [p, map.place(p).time]).sort((a, b) => a[1] - b[1]).map(([p]) => numberOf.get(p));

  // Every packet of ours must be among the packets that the command finds.
  const check = (what, filter, wanted) => {
    if (!filter) return console.log(`  ${what}: no command`);
    const found = new Set(tshark('-r', path, '-Y', filter, '-T', 'fields', '-e', 'frame.number').split(/\s+/).filter(Boolean).map(Number));
    const missing = wanted.filter(n => !found.has(n)).length;
    console.log(`  ${what}: ${missing ? `MISSING ${missing}` : 'ok'}, ours ${wanted.length}, tshark ${found.size}`);
  };
  console.log(`Recording ${process.argv.indexOf(path) - 1}: ${traffic.packets.length} packets`);
  Object.values(map.findings).forEach((f, i) => check(`finding ${f.kind}`, f.filter, problems[i].packets.map(p => numberOf.get(p))));
  map.story.forEach((event, i) => check(`event ${i + 1}`, event.filter, event.packets.map(n => sorted[n])));

  const lines = tshark('-r', path, '-q', '-z', 'conv,tcp').split('\n').filter(line => line.includes('<->'));
  const talks = buildTalks(traffic.connections, map.place).filter(t => t.protocol === 'TCP');
  const frames = lines.reduce((sum, line) => sum + Number(line.trim().split(/\s{2,}/).at(-1) && /(\d+)\s+[\d.,]+\s*\w*\s+[\d.,]+\s+[\d.,]+\s*$/.exec(line)?.[1]), 0);
  console.log(`  TCP conversations: ours ${talks.length} with ${talks.reduce((sum, t) => sum + t.packets, 0)} packets, tshark ${lines.length} with ${frames}`);
}
