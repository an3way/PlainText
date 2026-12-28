// ARP spoofing, beacons, uploads and weak protection: each with dangerous and with normal traffic.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze, groupConnections } from '../js/parse/connections.js';
import { openHandshakes } from '../js/parse/deep.js';
import { readArp } from '../js/parse/arp.js';
import { findArpSpoofing } from '../js/detect/arp.js';
import { findBeacons } from '../js/detect/beacons.js';
import { findUploads } from '../js/detect/uploads.js';
import { findWeakProtection } from '../js/detect/weak.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';
import { bytes, fromHex, ME, MY_MAC, packet, setTime, talk } from './helpers.js';

const ROUTER = '192.168.1.1';
const EVIL = '192.168.1.66';
const [ROUTER_MAC, EVIL_MAC] = ['00:11:22:00:00:99', '00:11:22:00:00:66'];
const SITE = '192.0.2.80';
const traffic = packets => ({ packets, connections: groupConnections(packets), own: [ME], loopback: false });
const arp = (mac, address, target, asks = false) => ({ ...packet(), src: undefined, dst: undefined, srcPort: undefined, dstPort: undefined, protocol: 'ARP', length: 42, payload: undefined, arp: { asks, mac, address, target, targetMac: '00:00:00:00:00:00' } });
const web = (mac, count = 3) => Array.from({ length: count }, (_, i) => packet(ME, SITE, 50000, 80, bytes('x'), { dstMac: mac, seq: i + 1 }));

test('an ARP message is read, damaged ones are not', () => {
  const data = fromHex('0001080006040002001122000099c0a80101001122000001c0a80114');
  assert.deepEqual(readArp(data), { asks: false, mac: ROUTER_MAC, address: ROUTER, targetMac: MY_MAC, target: ME });
  assert.equal(readArp(data.subarray(0, 27)), null);
  assert.equal(readArp(new Uint8Array(28)), null);
});

const attack = () => [
  arp(MY_MAC, ME, ROUTER, true), arp(ROUTER_MAC, ROUTER, ME), ...web(ROUTER_MAC),
  packet(EVIL, ME, 5000, 5001, bytes('hi'), { srcMac: EVIL_MAC, protocol: 'UDP' }),
  arp(EVIL_MAC, EVIL, ME, true), // it has to find the card of its victim first
  ...Array.from({ length: 5 }, () => arp(EVIL_MAC, ROUTER, ME)), ...web(EVIL_MAC),
];

test('ARP spoofing of the router is found, with both cards', () => {
  const [finding, ...rest] = findArpSpoofing(traffic(attack()));
  assert.equal(rest.length, 0);
  assert.equal(finding.title, 'Two devices claim to be the router');
  assert.deepEqual([finding.mac, finding.level], [EVIL_MAC, 'Likely']);
  assert.match(finding.proof[0], /is at 00:11:22:00:00:99\n.*is at 00:11:22:00:00:66/);
});

test('the map leads the traffic through the device in the middle, and the story tells it', () => {
  const all = traffic(attack());
  const { nodes, packets, findings, story } = buildMap(all, findProblems(all));
  const [key, node] = Object.entries(nodes).find(([, n]) => n.mac === EVIL_MAC);
  assert.equal(node.name, EVIL);
  assert.equal(Object.values(nodes).find(n => n.name === ROUTER).bad, undefined); // the victim is not the suspect
  assert.match(node.about, /Traffic of others goes through this device/);
  assert.deepEqual(packets.filter(p => p.protocol === 'TCP').map(p => p.via), [undefined, undefined, undefined, key, key, key]);
  assert.equal(Object.values(findings).find(f => f.short === 'ARP spoofing').node, key);
  assert.ok(story.some(event => event.text === `Two network cards claimed the address ${ROUTER}`));
});

test('a spoofer without an own address still gets a place on the map', () => {
  const all = traffic(attack().filter(p => p.src !== EVIL && p.arp?.address !== EVIL));
  const { nodes } = buildMap(all, findProblems(all));
  assert.ok(Object.values(nodes).some(n => n.name === 'Unknown device 00:66' && n.mac === EVIL_MAC && n.bad));
});

test('normal ARP, a moved address and a pair of routers stay silent', () => {
  const normal = [arp(MY_MAC, ME, ROUTER, true), arp(ROUTER_MAC, ROUTER, ME), ...web(ROUTER_MAC), arp(ROUTER_MAC, ROUTER, ME, true)];
  assert.deepEqual(findArpSpoofing(traffic(normal)), []);
  const moved = [...normal, arp(EVIL_MAC, '192.168.1.30', '192.168.1.30', true), arp('00:11:22:00:00:77', '192.168.1.30', '192.168.1.30', true)];
  assert.deepEqual(findArpSpoofing(traffic(moved)), []);
  assert.deepEqual(findArpSpoofing(traffic([...normal, ...Array.from({ length: 5 }, () => arp('00:00:5e:00:01:01', ROUTER, ME))])), []);
});

test('a replaced router is only a guess', () => {
  const [finding] = findArpSpoofing(traffic([arp(MY_MAC, ME, ROUTER, true), arp(ROUTER_MAC, ROUTER, ME), ...web(ROUTER_MAC), arp(MY_MAC, ME, ROUTER, true), arp(EVIL_MAC, ROUTER, ME), ...web(EVIL_MAC)]));
  assert.equal(finding.level, 'Guess');
});

// Contacts at the given times, each a small conversation.
const contacts = (times, port = 443) => times.flatMap((time, i) => {
  setTime(2000 + time);
  return talk(SITE, port, [['client', 'a'.repeat(100)], ['server', 'b'.repeat(50)]], { clientPort: 51000 + i });
});

test('regular contacts are found with their interval, irregular ones and clocks are not', () => {
  const [finding] = findBeacons(traffic(contacts([0, 30.4, 60.1, 90.3, 120, 150.2])));
  assert.match(finding.proof[0], /6 connections\nevery 30\.\d s/);
  assert.match(finding.sure, /^Likely/);
  assert.deepEqual(findBeacons(traffic(contacts([0, 7, 50, 61, 130, 150]))), []);
  assert.deepEqual(findBeacons(traffic(contacts([0, 0.1, 0.2, 0.3, 0.4, 0.5]))), []);
  assert.deepEqual(findBeacons(traffic(contacts([0, 30, 60, 90, 120, 150], 123))), []);
});

test('a large upload is found, a large download is not', () => {
  const big = new Uint8Array(6e6);
  const [finding] = findUploads(traffic(talk(SITE, 443, [['client', big], ['server', 'ok']])));
  assert.match(finding.what, /sent 6\.2 MB to 192\.0\.2\.80/);
  assert.deepEqual(findUploads(traffic(talk(SITE, 443, [['client', 'give me'], ['server', big]]))), []);
  assert.deepEqual(findUploads(traffic(talk(SITE, 443, [['client', big], ['server', big]]))), []);
});

const { tls12, tls13 } = JSON.parse(readFileSync(new URL('./fixtures/tls.json', import.meta.url), 'utf8'));
const secure = async ({ chunks }, time, change = hex => hex) => {
  setTime(time);
  const all = traffic(talk(SITE, 443, chunks.map(([side, hex]) => [side, fromHex(change(hex))])));
  await openHandshakes(all.connections);
  return findWeakProtection(all).map(f => f.short);
};

test('expired certificates and old TLS are found, current ones are not', async () => {
  const [in2024, in2026] = [Date.UTC(2024, 5, 1) / 1000, Date.UTC(2026, 5, 1) / 1000];
  assert.deepEqual(await secure(tls12, in2024), []);
  assert.deepEqual(await secure(tls13, in2026), []);
  assert.deepEqual(await secure(tls12, in2026), ['Bad certificate']);
  // The version of the answer (0303) is changed to TLS 1.0 (0301).
  assert.deepEqual(await secure(tls12, in2024, hex => hex.replace(/^(16030.{5}02.{6})0303/, '$10301')), ['Old TLS']);
});

test('Telnet, FTP and SMB version 1 are found by the answer of the server', () => {
  const weak = (port, lines) => findWeakProtection(traffic(talk('192.168.1.5', port, lines))).map(f => f.short);
  const smb = (start) => Uint8Array.from([0, 0, 0, 40, start, 0x53, 0x4d, 0x42, ...Array(36).fill(0)]);
  assert.deepEqual(weak(23, [['server', 'login: ']]), ['Telnet']);
  assert.deepEqual(weak(21, [['server', '220 ready\r\n']]), ['FTP']);
  assert.deepEqual(weak(445, [['client', smb(0xff)], ['server', smb(0xff)]]), ['SMBv1']);
  assert.deepEqual(weak(445, [['client', smb(0xff)], ['server', smb(0xfe)]]), []); // offered, but version 2 is used
  assert.deepEqual(weak(23, []), []);
  assert.deepEqual(weak(22, [['server', 'SSH-2.0-x\r\n']]), []);
});
