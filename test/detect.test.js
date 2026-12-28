// Every detector has dangerous traffic that it must find and normal traffic where it must stay silent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { groupConnections } from '../js/parse/connections.js';
import { findPasswords } from '../js/detect/passwords.js';
import { findPagesWithoutHttps } from '../js/detect/nohttps.js';
import { findPortScans } from '../js/detect/portscan.js';
import { findStrangeDns, looksRandom } from '../js/detect/dns.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';

const ME = '192.168.1.20';
const SITE = '192.0.2.80';

let clock = 1000;
const packet = (src, dst, srcPort, dstPort, data = '', more = {}) => ({
  seconds: Math.floor(clock), nanos: Math.round(clock % 1 * 1e9), length: 60 + data.length, protocol: 'TCP',
  src, dst, srcPort, dstPort, seq: 1, syn: false, ack: true, rst: false, fin: false, dns: null,
  payload: Uint8Array.from(Buffer.from(data, 'latin1')), ...more,
});

// A conversation: ['>', text] from the client, ['<', text] from the server.
function talk(port, lines, { server = SITE, client = ME, clientPort = 50000 } = {}) {
  const seq = { '>': 1, '<': 1 };
  return lines.map(([way, data]) => {
    const p = way === '>' ? packet(client, server, clientPort, port, data) : packet(server, client, port, clientPort, data);
    p.seq = seq[way];
    seq[way] += data.length;
    clock += 0.1;
    return p;
  });
}
const traffic = (packets, own = [ME]) => ({ packets, connections: groupConnections(packets), own, loopback: false });
const secrets = findings => findings.flatMap(f => f.proof.filter(part => part.secret).map(part => part.secret));
const post = (body, type = 'application/x-www-form-urlencoded', path = '/login') =>
  `POST ${path} HTTP/1.1\r\nHost: shop.example\r\nContent-Type: ${type}\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
const passwordsIn = (port, lines, options) => secrets(findPasswords(traffic(talk(port, lines, options))));

/* ---------- passwords ---------- */
test('password in an HTTP form', () => {
  const [finding] = findPasswords(traffic(talk(80, [['>', post('email=sam%40mail.example&password=sun+flower%21')]])));
  assert.deepEqual(secrets([finding]), ['sun flower!']);
  assert.match(finding.proof[0], /user: sam@mail\.example/);
  assert.match(finding.what, /shop\.example/);
});

test('a form split over packets that arrive in the wrong order, one of them twice', () => {
  const text = post('user=sam&userPassword=moon77');
  const [a, b, c] = talk(80, [['>', text.slice(0, 90)], ['>', text.slice(90, -8)], ['>', text.slice(-8)]]);
  assert.deepEqual(secrets(findPasswords(traffic([a, c, b, b]))), ['moon77']);
});

test('password in JSON, in a multipart form and in the address', () => {
  assert.deepEqual(passwordsIn(80, [['>', post('{"user":{"login":"sam","password":"star9"}}', 'application/json')]]), ['star9']);
  assert.deepEqual(passwordsIn(80, [['>', post('--x\r\nContent-Disposition: form-data; name="pwd"\r\n\r\nrain5\r\n--x--', 'multipart/form-data; boundary=x')]]), ['rain5']);
  assert.deepEqual(passwordsIn(80, [['>', 'GET /in?name=sam&pass=wind3 HTTP/1.1\r\nHost: a.example\r\n\r\n']]), ['wind3']);
});

test('HTTP Basic is reported once, even if the browser sends it with every request', () => {
  const request = `GET / HTTP/1.1\r\nHost: cam.example\r\nAuthorization: Basic ${btoa('admin:snow4')}\r\n\r\n`;
  const [finding] = findPasswords(traffic(talk(80, [['>', request], ['>', request]])));
  assert.deepEqual(secrets([finding]), ['snow4']);
  assert.equal(finding.packets.length, 2);
  assert.match(finding.sure, /^Sure/);
});

test('FTP and Telnet passwords', () => {
  assert.deepEqual(passwordsIn(21, [['<', '220 hello\r\n'], ['>', 'USER sam\r\n'], ['<', '331 ok\r\n'], ['>', 'PASS leaf8\r\n']]), ['leaf8']);
  assert.deepEqual(passwordsIn(23, [
    ['<', '\xff\xfd\x18login: '], ['>', 's'], ['<', 's'], ['>', 'am\r\n'], ['<', '\r\nPassword: '],
    ['>', '\xff\xfb\x18r'], ['>', 'oo'], ['>', 'x\x7f'], ['>', 't1\r\0'],
  ]), ['root1']);
});

test('normal traffic without passwords stays silent', () => {
  const quiet = [
    [80, [['>', post('q=password+manager&passenger=Sam')]]],
    [80, [['>', post('password=&show_password=1')]]],
    [80, [['>', 'GET /password/reset HTTP/1.1\r\nHost: a.example\r\n\r\n']]],
    [80, [['>', post('{"password":', 'application/json')]]],
    [21, [['>', 'USER anonymous\r\n'], ['>', 'PASS guest@example.com\r\n']]],
    [23, [['<', 'Last password: changed today\r\n$ '], ['>', 'ls\r\n']]],
    [443, [['>', '\x16\x03\x01' + post('password=hidden')]]],
  ];
  for (const [port, lines] of quiet) assert.deepEqual(passwordsIn(port, lines), [], lines[0][1].slice(0, 60));
});

test('traffic inside one computer is not reported, it never crossed a network', () => {
  assert.deepEqual(passwordsIn(80, [['>', post('password=abc123')]], { server: ME }), []);
});

/* ---------- pages without HTTPS ---------- */
const ask = (host, path = '/') => ['>', `GET ${path} HTTP/1.1\r\nHost: ${host}\r\n\r\n`];
const reply = (status, type, extra = '') => ['<', `HTTP/1.1 ${status} X\r\nContent-Type: ${type}\r\n${extra}\r\n<html>`];

test('a page over HTTP', () => {
  const [finding, ...rest] = findPagesWithoutHttps(traffic(talk(80, [
    ask('news.example', '/story?id=secret'), reply(200, 'text/html; charset=utf-8'), ask('news.example', '/photo'), reply(200, 'image/png'),
  ])));
  assert.equal(rest.length, 0);
  assert.deepEqual(finding.proof, ['GET /story']);
});

test('a redirect to HTTPS, files and connection checks stay silent', () => {
  const quiet = [
    [ask('shop.example'), reply(301, 'text/html', 'Location: https://shop.example/\r\n')],
    [ask('update.example', '/list'), reply(200, 'application/json')],
    [ask('captive.apple.com'), reply(200, 'text/html')],
    [ask('a.example'), reply(404, 'text/html')],
  ];
  for (const lines of quiet) assert.deepEqual(findPagesWithoutHttps(traffic(talk(80, lines))), [], lines[0][1]);
});

/* ---------- port scans ---------- */
function knock(ports, { gap = 0.1, answer = 'closed', src = '192.168.1.66', dst = ME } = {}) {
  return ports.flatMap((port, i) => {
    clock += gap;
    const syn = packet(src, dst, 40000 + i, port, '', { syn: true, ack: false, seq: i });
    if (answer === 'none') return [syn];
    return [syn, packet(dst, src, port, 40000 + i, '', answer === 'open' ? { syn: true } : { rst: true })];
  });
}
const portList = count => Array.from({ length: count }, (_, i) => 20 + i);

test('a port scan, with closed ports and with a silent firewall', () => {
  const [finding] = findPortScans(traffic(knock(portList(24))));
  assert.match(finding.what, /192\.168\.1\.66 tried 24 different ports of 192\.168\.1\.20/);
  assert.match(finding.proof[0], /port 20: closed/);
  assert.equal(findPortScans(traffic(knock(portList(15), { answer: 'none' }))).length, 1);
  assert.match(findPortScans(traffic(knock(portList(20), { src: ME, dst: SITE })))[0].title, /^This computer/);
});

test('a normal visit long before or after the scan is not counted as part of it', () => {
  const pair = { src: ME, dst: SITE };
  const before = knock([443], { ...pair, answer: 'open' });
  clock += 80;
  const scan = knock(portList(20), { ...pair, gap: 0.01 });
  clock += 80;
  const after = knock([8443], { ...pair, answer: 'open' });
  const [finding, ...rest] = findPortScans(traffic([...before, ...scan, ...after]));
  assert.equal(rest.length, 0);
  assert.match(finding.what, /tried 20 different ports of 192\.0\.2\.80 in 0\.\d seconds/);
  assert.equal(finding.packets.length, 20);
});

test('a normal visit seconds before or after the scan does not make it longer', () => {
  const pair = { src: ME, dst: SITE };
  const before = knock([25], { ...pair, answer: 'open' });
  clock += 5;
  const scan = knock(portList(20), { ...pair, gap: 0.01 });
  clock += 5;
  const after = knock([25], { ...pair, answer: 'open' });
  const [finding] = findPortScans(traffic([...before, ...scan, ...after]));
  assert.match(finding.what, /tried 20 different ports of 192\.0\.2\.80 in 0\.\d seconds/);
  assert.match(finding.proof[0], /^\+0\.00s  port 20:/);
  assert.equal(finding.packets.length, 20);
});

test('normal connections are not a port scan', () => {
  const quiet = {
    'only 14 ports': knock(portList(14)),
    'many connections to one port': knock(Array(100).fill(443)),
    'the same ports slowly': knock(portList(24), { gap: 1 }),
    'many ports that all work': knock(portList(30), { answer: 'open' }),
    'one port on many devices': portList(30).flatMap(i => knock([80], { dst: `192.168.1.${i}` })),
  };
  for (const [name, packets] of Object.entries(quiet)) assert.deepEqual(findPortScans(traffic(packets)), [], name);
});

/* ---------- DNS ---------- */
const lookUp = names => names.map(name => packet(ME, '192.168.1.1', 5000, 53, '', {
  protocol: 'UDP', dns: { kind: 'DNS', response: false, failed: false, questions: [{ name, type: 'TXT' }], answers: [], additional: [] },
}));
const randomNames = (count, domain) => Array.from({ length: count }, (_, i) => `${(i + 11).toString(36)}q7x9kz4mw2vb8tr5jn3hd.${domain}`);

test('many random names under one domain', () => {
  const [finding, ...rest] = findStrangeDns(traffic(lookUp(randomNames(12, 'sync.example'))));
  assert.equal(rest.length, 0);
  assert.match(finding.what, /^12 long, random-looking names under sync\.example/);
  assert.match(finding.sure, /^Not sure/);
  assert.match(findStrangeDns(traffic(lookUp(randomNames(10, 'evil.co.uk'))))[0].what, /under evil\.co\.uk/);
});

test('normal names are not strange', () => {
  const quiet = {
    'a few random names': randomNames(9, 'cdn.example'),
    'the same name again and again': Array(50).fill(randomNames(1, 'cdn.example')[0]),
    'random names of different domains': Array.from({ length: 30 }, (_, i) => randomNames(1, `site${i}.example`)[0]),
    'long names made of words': Array.from({ length: 30 }, (_, i) => `safebrowsing-image-service-${i}.big.example`),
    'addresses looked up backwards': Array.from({ length: 30 }, (_, i) => `${i}.0.0.0.b1c2d3f4g5h6j7k8l9m0n1p2.ip6.arpa`),
  };
  for (const [name, names] of Object.entries(quiet)) assert.deepEqual(findStrangeDns(traffic(lookUp(names))), [], name);
  assert.equal(looksRandom('international-newsletters'), false);
});

/* ---------- on the map ---------- */
test('findings are linked to a device, a time and their packets', () => {
  const t = traffic([
    ...talk(443, [['>', 'x'.repeat(5000)]], { server: '192.0.2.1' }),
    ...talk(80, [['>', post('password=abc123')]]),
  ]);
  const map = buildMap(t, findProblems(t));
  const { f0 } = map.findings;
  assert.equal(map.nodes[f0.node].name, 'shop.example');
  assert.equal(map.nodes[f0.node].bad, true);
  assert.equal(f0.at, map.packets[1].time);
  assert.deepEqual(map.packets.map(p => p.finding), [undefined, 'f0']);
  assert.ok(!JSON.stringify(map.packets).includes('abc123')); // the list never shows it
});
