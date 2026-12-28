import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHelloReader, readClientHello } from '../js/parse/tls.js';
import { readHttp } from '../js/parse/http.js';
import { groupConnections } from '../js/parse/connections.js';
import { buildMap } from '../js/map.js';

const bytes = text => [...Buffer.from(text)];
const u16 = value => [value >> 8, value & 255];
const ME = '192.168.1.20';

/* ---------- TLS ---------- */
function clientHello(name, { padding = 0 } = {}) {
  const host = bytes(name);
  const extensions = [
    ...u16(21), ...u16(padding), ...Array(padding).fill(0),
    ...u16(0), ...u16(host.length + 5), ...u16(host.length + 3), 0, ...u16(host.length), ...host,
  ];
  const body = [3, 3, ...Array(32).fill(7), 0, ...u16(2), 0x13, 1, 1, 0, ...u16(extensions.length), ...extensions];
  const message = [1, 0, ...u16(body.length), ...body];
  return Uint8Array.from([22, 3, 1, ...u16(message.length), ...message]);
}

test('the site name is read from a ClientHello', () => {
  assert.deepEqual(readClientHello(clientHello('Shop.Example')), { done: true, serverName: 'shop.example' });
  assert.equal(readClientHello(clientHello('<img src=x>')).serverName, null);
});

test('a ClientHello split into several packets, in the wrong order', () => {
  const hello = clientHello('big.example', { padding: 2000 });
  const read = createHelloReader(0xffffff00); // the sequence number runs over 32 bits
  assert.equal(read(0xffffff00, hello.subarray(0, 1000)).done, false);
  assert.equal(read(1500 - 256, hello.subarray(1500)).done, false);
  assert.equal(read(1000 - 256, hello.subarray(1000, 1500)).serverName, 'big.example');
});

test('damaged ClientHello messages never throw', () => {
  let seed = 1;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  const hello = clientHello('a.example');
  for (let i = 0; i < 20000; i++) {
    const copy = Uint8Array.from(hello);
    for (let n = 0; n <= random(3); n++) copy[random(copy.length)] = random(256);
    readClientHello(copy.subarray(0, random(copy.length + 1)));
  }
});

/* ---------- HTTP ---------- */
test('HTTP requests and answers', () => {
  const read = text => readHttp(Uint8Array.from(bytes(text)));
  assert.deepEqual(read('GET /a?b=1 HTTP/1.1\r\nHost: Site.example:80\r\n\r\n'), { method: 'GET', path: '/a?b=1', host: 'site.example' });
  assert.deepEqual(read('HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\n\r\n'), { status: 404, contentType: 'text/html' });
  assert.equal(read('GETTING something else'), null);
});

/* ---------- map ---------- */
let clock = 0;
const packet = (src, dst, srcPort, dstPort, payload = [], more = {}) => ({
  seconds: clock++, nanos: 0, length: 60 + payload.length, protocol: 'TCP', src, dst, srcPort, dstPort,
  seq: 1, syn: false, ack: true, rst: false, fin: false, payload: Uint8Array.from(payload), dns: null, ...more,
});
const answer = (name, address) => packet('192.168.1.1', ME, 53, 4000, [], {
  protocol: 'UDP',
  dns: { kind: 'DNS', response: true, failed: false, questions: [{ name, type: 'A' }], answers: [{ name, type: 'A', value: address }], additional: [] },
});
function build(packets, { own = [ME], loopback = false } = {}) {
  groupConnections(packets);
  return buildMap({ packets, own, loopback });
}
const nodeNamed = (map, name) => Object.values(map.nodes).find(n => n.name === name);

test('names come from TLS first, then DNS, then the address', () => {
  const map = build([
    answer('cdn.example', '192.0.2.1'), answer('dns.example', '192.0.2.2'),
    packet(ME, '192.0.2.1', 5000, 443, clientHello('tls.example')),
    packet(ME, '192.0.2.2', 5001, 443), packet(ME, '192.0.2.3', 5002, 443),
  ]);
  assert.deepEqual(Object.values(map.nodes).map(n => n.name).sort(), ['192.0.2.3', 'Router', 'This computer', 'dns.example', 'tls.example']);
  assert.equal(nodeNamed(map, 'tls.example').lock, 'closed');
  assert.match(nodeNamed(map, 'dns.example').about, /DNS answer/);
  assert.equal(nodeNamed(map, 'Router').kind, 'router');
});

test('HTTP is marked as readable, and the text hides what follows "?"', () => {
  const map = build([packet(ME, '192.0.2.9', 5000, 80, bytes('GET /login?password=secret HTTP/1.1\r\nHost: old.example\r\n\r\n'))]);
  assert.equal(nodeNamed(map, 'old.example').lock, 'open');
  assert.equal(map.packets[0].info, 'GET /login?…');
  assert.ok(!JSON.stringify(map).includes('secret'));
});

const visit = (address, host, port) => packet(ME, address, port, 80, bytes(`GET / HTTP/1.1\r\nHost: ${host}\r\n\r\n`));

test('a local device with one name is one place, also where only its address is visible', () => {
  const map = build([
    packet(ME, '192.168.1.5', 5000, 22), visit('192.168.1.5', 'shop.test', 5001), visit('192.168.1.5', '192.168.1.5', 5002),
  ]);
  assert.deepEqual(Object.values(map.nodes).map(n => n.name), ['This computer', 'shop.test']);
  assert.equal(map.nodes.n0.ip, '192.168.1.5');
  assert.deepEqual(map.packets.map(p => p.to), ['n0', 'n0', 'n0']);
});

test('an address is not merged with a name if that would be a guess', () => {
  const internet = build([packet(ME, '192.0.2.5', 5000, 22), visit('192.0.2.5', 'shop.test', 5001)]);
  assert.ok(nodeNamed(internet, '192.0.2.5')); // one internet address can hold many sites
  const twoNames = build([packet(ME, '192.168.1.5', 5000, 22), visit('192.168.1.5', 'a.test', 5001), visit('192.168.1.5', 'b.test', 5002)]);
  assert.ok(nodeNamed(twoNames, '192.168.1.5'));
});

test('many sites: the biggest are shown, the rest is one group', () => {
  const packets = Array.from({ length: 30 }, (_, i) => packet(ME, `192.0.2.${i + 1}`, 5000 + i, 443, Array(i * 10).fill(0)));
  const map = build(packets);
  assert.equal(Object.keys(map.nodes).length, 12); // this computer, 10 sites, the group
  assert.equal(map.nodes.n0.name, '192.0.2.30');
  assert.equal(map.nodes.others.name, '20 others');
  assert.equal(map.packets[0].to, 'others');
  assert.equal(map.packets[0].toName, '192.0.2.1'); // the list still shows the real address
});

test('names from packets cannot clash with our own keys', () => {
  const map = build([packet(ME, '192.0.2.1', 5000, 443, clientHello('you')), packet(ME, '192.0.2.2', 5001, 443, clientHello('__proto__'))]);
  assert.equal(map.nodes.you.name, 'This computer');
  assert.ok(nodeNamed(map, '__proto__'));
});

test('loopback shows programs by port', () => {
  const map = build([packet('127.0.0.1', '127.0.0.1', 50000, 8080), packet('127.0.0.1', '127.0.0.1', 8080, 50000)], { own: ['127.0.0.1'], loopback: true });
  assert.equal(map.nodes.n0.name, 'Port 8080 (TCP)');
  assert.deepEqual(map.packets.map(p => p.from), ['you', 'n0']);
});

test('packets are sorted by time and unknown ones stay in the list', () => {
  const late = packet(ME, '192.0.2.1', 5000, 443);
  const early = { seconds: 0, nanos: 0, length: 42, protocol: 'ARP', srcMac: '02:00:00:00:00:01', dstMac: 'ff:ff:ff:ff:ff:ff' };
  const map = build([late, early]);
  assert.equal(map.packets[0].type, 'ARP');
  assert.equal(map.packets[0].fromName, '02:00:00:00:00:01');
  assert.equal(map.packets[0].from, null);
});
