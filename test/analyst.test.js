// Commands, filter, conversations, report, profiles and the comparison of two recordings.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { commandFor, filterFor, isSafeAddress, isSafeName } from '../js/analyst/commands.js';
import { readFilter } from '../js/analyst/filter.js';
import { buildTalks, countProtocols } from '../js/analyst/talks.js';
import { buildReport } from '../js/analyst/report.js';
import { analyze, groupConnections } from '../js/parse/connections.js';
import { readCapture } from '../js/parse/capture.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';
import { compare, takeSnapshot } from '../js/compare.js';
import { giveAdvice, guessBrowser, optionOrder, readUserAgent } from '../js/profile.js';
import { findTracker } from '../js/trackers.js';
import { bytes, ME, packet, talk, toPcap } from './helpers.js';

const SITE = '192.0.2.80';
const traffic = packets => ({ packets, connections: groupConnections(packets), own: [ME], loopback: false });
const login = () => talk(SITE, 80, [['client', 'POST /login HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Mozilla/5.0 Firefox/128.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 26\r\n\r\nuser=sam&password=secret-1'], ['server', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n']]);

test('a filter names addresses and ports', () => {
  const packets = login();
  groupConnections(packets);
  assert.equal(filterFor(packets), `ip.addr == ${SITE} && ip.addr == ${ME} && tcp.port == 80`);
  assert.equal(commandFor(filterFor(packets, 'http')), `tshark -r capture.pcap -Y 'ip.addr == ${SITE} && ip.addr == ${ME} && tcp.port == 80 && (http)'`);
});

test('nothing from a recording can get out of a command', () => {
  for (const bad of ["1.2.3.4'; rm -rf /", '$(id)', '`id`', '1.2.3.4 || 1', '', undefined, '-r']) {
    assert.equal(isSafeAddress(bad), false);
    assert.equal(isSafeName(bad), false);
  }
  assert.ok(isSafeAddress('fe80::1') && isSafeAddress('10.0.0.2') && isSafeName('a-b.example'));
  assert.equal(filterFor([{ src: "x'y", dst: ME }]), null);
  assert.equal(commandFor("a'b"), null);
});

test('the filter of the packet list', () => {
  const row = { from: 'This computer', to: 'shop.example', type: 'HTTP', info: 'GET /', src: ME, dst: SITE, srcPort: 50000, dstPort: 80, protocol: 'TCP' };
  for (const good of ['', 'shop', 'this computer', 'host:shop.example proto:http', 'port:80 ip:192.0.2.80', 'proto:tcp get', 'ip:192.0.2.']) assert.ok(readFilter(good)(row), good);
  for (const bad of ['port:8', 'proto:tls', 'ip:192.0.2.8', 'host:other', 'port:x']) assert.ok(!readFilter(bad)(row), bad);
});

test('conversations and protocols are counted', () => {
  const packets = login();
  const map = buildMap(traffic(packets));
  const [talkRow] = buildTalks(groupConnections(packets), map.place);
  assert.deepEqual([talkRow.client, talkRow.server, talkRow.port, talkRow.packets, talkRow.up + talkRow.down], ['This computer', 'shop.example', 80, 5, talkRow.bytes]);
  const protocols = countProtocols(map.packets);
  assert.equal(protocols.reduce((sum, p) => sum + p.packets, 0), 5);
  assert.ok(Math.abs(protocols.reduce((sum, p) => sum + p.share, 0) - 1) < 1e-9);
});

test('the report holds findings and commands, but no secrets and no working Markdown from the recording', () => {
  const all = traffic(login());
  const map = buildMap(all, findProblems(all));
  const report = buildReport({ ...map, file: { name: '<img src=x>[a](b)', facts: ['5 packets'] } });
  assert.match(report, /### A password was sent in plain text/);
  assert.match(report, /password: \[hidden\]/);
  assert.match(report, /tshark -r capture\.pcap/);
  assert.ok(!report.includes('secret-1'));
  assert.doesNotMatch(report, /(?<!\\)<img|(?<!\\)\[a/); // a backslash takes the meaning away
});

test('systems, browsers and trackers', () => {
  assert.equal(optionOrder(Uint8Array.from([2, 4, 5, 180, 1, 3, 3, 8, 1, 1, 4, 2])), '2,1,3,1,1,4'); // Windows
  assert.equal(optionOrder(Uint8Array.from([2, 0, 0])), '2'); // a false length must not loop
  assert.equal(readUserAgent('Mozilla/5.0 (X11) Chrome/126.0 Safari/537.36 Edg/126.0'), 'Edge 126');
  assert.equal(readUserAgent('curl/8.5.0'), 'curl 8.5.0');
  assert.match(guessBrowser({ extensions: [0x1a1a, 0, 17613] }), /Chromium/);
  assert.match(guessBrowser({ extensions: [0, 28, 34] }), /Firefox/);
  assert.equal(guessBrowser({ extensions: [0, 10, 11] }), null);
  assert.equal(findTracker('stats.g.doubleclick.net').company, 'Google');
  assert.equal(findTracker('notdoubleclick.net'), null);
  assert.equal(findTracker(undefined), null);
});

test('a profile tells about a device, and there are always three pieces of advice', () => {
  const all = traffic([...login(), ...talk('192.0.2.9', 80, [['client', 'GET / HTTP/1.1\r\nHost: ads.criteo.com\r\n\r\n']], { clientPort: 50001 })]);
  const { profiles, advice } = buildMap(all, findProblems(all));
  const [me] = profiles;
  assert.deepEqual([me.key, me.siteCount, me.programs[0].text], ['you', 2, 'Firefox 128']);
  assert.deepEqual(me.trackers, [{ company: 'Criteo', country: 'France', connections: 1, lookups: 0 }]);
  assert.equal(advice.length, 3);
  assert.match(advice[0], /password/);
  assert.equal(giveAdvice([], []).length, 3);
});

test('the comparison finds exactly the foreign device', () => {
  const snapshot = packets => takeSnapshot(traffic(packets));
  const normal = [...login(), packet('192.168.1.7', ME, 5, 6, bytes('x'), { protocol: 'UDP' })];
  const foreign = packet('192.168.1.99', ME, 5, 6, bytes('x'), { protocol: 'UDP', srcMac: '00:11:22:00:00:99' });
  const result = compare(snapshot(normal), snapshot([...normal, foreign, ...talk('192.168.1.7', 22, [['server', 'SSH']], { clientPort: 7 })]));
  assert.deepEqual(result.newDevices.map(d => d.address), ['192.168.1.99']);
  assert.deepEqual([result.goneDevices, result.newSites, result.newPorts], [[], [], ['192.168.1.7 port 22']]);
  assert.deepEqual(compare(snapshot(normal), snapshot(normal)).newDevices, []);
});

test('the written capture files are read back the same', () => {
  const packets = login();
  const file = toPcap(packets);
  const { packets: again } = analyze(readCapture(file.buffer.slice(file.byteOffset, file.byteOffset + file.length)).packets);
  assert.deepEqual(again.map(p => [p.src, p.dstPort, p.seq, Buffer.from(p.payload).toString()]), packets.map(p => [p.src, p.dstPort, p.seq, Buffer.from(p.payload).toString()]));
});
