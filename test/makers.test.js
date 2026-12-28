import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readMakers, describeMac } from '../js/makers.js';
import { readCapture } from '../js/parse/capture.js';
import { analyze, groupConnections } from '../js/parse/connections.js';
import { buildMap } from '../js/map.js';

const LIST = readMakers('# a comment\nBig Maker\t001122 a0b0c0\nSmall Maker\ta0b0c01\nTiny Maker\ta0b0c0123\n');

test('the start of the address gives the maker, and the longest entry wins', () => {
  assert.equal(describeMac('00:11:22:33:44:55', LIST), 'Big Maker');
  assert.equal(describeMac('a0:b0:c0:99:44:55', LIST), 'Big Maker');
  assert.equal(describeMac('a0:b0:c0:1f:44:55', LIST), 'Small Maker'); // big blocks are divided between small companies
  assert.equal(describeMac('a0:b0:c0:12:34:55', LIST), 'Tiny Maker');
});

test('random and unknown addresses are named as such', () => {
  for (const mac of ['02:11:22:33:44:55', 'a6:11:22:33:44:55', 'fe:11:22:33:44:55']) {
    assert.equal(describeMac(mac, LIST), 'Random address, maker unknown');
  }
  assert.equal(describeMac('00:99:99:33:44:55', LIST), 'Maker not in the list');
  assert.equal(describeMac('00:11:22:33:44:55', null), null); // the list could not be loaded
  assert.equal(describeMac('ff:ff:ff:ff:ff:ff', LIST), null); // everybody, not a device
  assert.equal(describeMac('01:00:5e:00:00:01', LIST), null); // a group
  assert.equal(describeMac(undefined, LIST), null);
});

const published = readMakers(readFileSync(new URL('../vendor/ieee/makers.txt', import.meta.url), 'utf8'));

test('the published list knows real makers', () => {
  assert.match(describeMac('08:00:27:00:00:00', published), /^PCS Systemtechnik/); // VirtualBox
  assert.match(describeMac('b8:27:eb:00:00:00', published), /^Raspberry Pi/);
  assert.match(describeMac('c8:5c:e2:70:00:00', published), /^SYNERGY/i); // a divided block
  assert.ok(published.size > 40000);
  assert.deepEqual([...published.values()].filter(name => /&#?\w+;/.test(name)), []);
});

/* ---------- map ---------- */
const ME = '192.168.1.20';
const MAC = { me: '00:11:22:00:00:01', router: 'a0:b0:c0:00:00:01', phone: 'a6:00:00:00:00:01', camera: 'a0:b0:c0:10:00:01' };
let clock = 0;
const packet = (src, dst, srcMac, dstMac, more = {}) => ({
  seconds: clock++, nanos: 0, length: 60, protocol: 'TCP', src, dst, srcMac, dstMac, srcPort: 5000, dstPort: 443,
  seq: 1, syn: false, ack: true, rst: false, fin: false, payload: new Uint8Array(0), dns: null, ...more,
});
function build(packets) {
  groupConnections(packets);
  return Object.values(buildMap({ packets, own: [ME], loopback: false, makers: LIST }).nodes);
}

test('devices at home get a maker, sites on the internet do not', () => {
  const nodes = build([
    packet(ME, '192.0.2.1', MAC.me, MAC.router), packet('192.0.2.1', ME, MAC.router, MAC.me, { srcPort: 443, dstPort: 5000 }),
    packet(ME, '192.168.1.30', MAC.me, MAC.phone), packet(ME, '192.168.1.31', MAC.me, MAC.camera),
  ]);
  const maker = Object.fromEntries(nodes.map(n => [n.name, n.maker]));
  assert.deepEqual(maker, {
    'This computer': 'Big Maker', '192.0.2.1': null, // its packets carry the address of the router
    '192.168.1.30': 'Random address, maker unknown', '192.168.1.31': 'Small Maker',
  });
  assert.equal(nodes.find(n => n.name === '192.168.1.31').mac, MAC.camera);
});

test('a local address behind the router gets no maker either', () => {
  const nodes = build([packet(ME, '192.0.2.1', MAC.me, MAC.router), packet(ME, '192.168.7.5', MAC.me, MAC.router)]);
  assert.equal(nodes.find(n => n.name === '192.168.7.5').maker, null);
});

test('the router itself is recognised when it answers DNS', () => {
  const answer = packet('192.168.1.1', ME, MAC.router, MAC.me, {
    protocol: 'UDP', srcPort: 53, dns: { kind: 'DNS', response: true, failed: false, questions: [], answers: [], additional: [] },
  });
  const nodes = build([answer, packet(ME, '192.0.2.1', MAC.me, MAC.router)]);
  assert.equal(nodes.find(n => n.name === 'Router').maker, 'Big Maker');
  const announce = packet('192.168.1.1', '239.255.255.250', MAC.router, '01:00:5e:7f:ff:fa', {
    protocol: 'UDP', dstPort: 1900, ssdp: { announces: true, server: 'ExampleRouter/7' },
  });
  assert.equal(build([announce, answer]).find(n => n.name === 'Router').model, 'ExampleRouter/7');
});

test('both machines of the demo have a VirtualBox network card', () => {
  const data = new Uint8Array(readFileSync(new URL('../samples/demo.pcap', import.meta.url)));
  const nodes = Object.values(buildMap({ ...analyze(readCapture(data.buffer).packets), makers: published }).nodes);
  assert.equal(nodes.length, 2);
  for (const n of nodes) assert.match(n.maker, /^PCS Systemtechnik/);
});
