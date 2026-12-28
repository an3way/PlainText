// Names that devices give themselves: DHCP, mDNS, LLMNR, NetBIOS and SSDP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readDhcp } from '../js/parse/dhcp.js';
import { readNetbios } from '../js/parse/netbios.js';
import { readSsdp } from '../js/parse/ssdp.js';
import { readDns } from '../js/parse/dns.js';
import { cleanName } from '../js/names.js';
import { groupConnections } from '../js/parse/connections.js';
import { buildMap } from '../js/map.js';

const bytes = text => [...Buffer.from(text)];
const u16 = value => [value >> 8, value & 255];
const ip = address => address.split('.').map(Number);
const mac = address => address.split(':').map(part => parseInt(part, 16));

/* ---------- messages ---------- */
const PHONE = '00:11:22:00:00:05';
function dhcp({ op = 1, type = 3, hostname, requested, your = '0.0.0.0', client = PHONE }) {
  const option = (code, data) => [code, data.length, ...data];
  return Uint8Array.from([
    op, 1, 6, 0, ...Array(8).fill(0), ...ip('0.0.0.0'), ...ip(your), ...Array(8).fill(0), ...mac(client), ...Array(10 + 192).fill(0),
    99, 130, 83, 99, 0, ...option(53, [type]),
    ...hostname === undefined ? [] : option(12, bytes(hostname)), ...requested ? option(50, ip(requested)) : [], 255,
  ]);
}

const dnsName = name => [...name.split('.').flatMap(label => [label.length, ...bytes(label)]), 0];
const record = (name, type, data) => [...dnsName(name), ...u16(type), 0x80, 1, 0, 0, 0, 120, ...u16(data.length), ...data];
const dnsAnswer = (...records) => Uint8Array.from([0, 0, 0x84, 0, 0, 0, ...u16(records.length), 0, 0, 0, 0, ...records.flat()]);
const txt = (...texts) => texts.flatMap(text => [text.length, ...bytes(text)]);

// NetBIOS writes every half byte as a letter from A to P. The 16th byte says what the name is for.
const netbiosName = (name, use) => [32, ...[...bytes(name.padEnd(15)), use].flatMap(b => [65 + (b >> 4), 65 + (b & 15)]), 0];
const netbios = (name, address, { use = 0, group = false } = {}) => Uint8Array.from([
  0, 1, 0x29, 0x10, 0, 1, 0, 0, 0, 0, 0, 1, ...netbiosName(name, use), 0, 32, 0, 1,
  0xc0, 12, 0, 32, 0, 1, 0, 0, 0, 60, 0, 6, ...u16(group ? 0x8000 : 0), ...ip(address),
]);

/* ---------- reading ---------- */
test('DHCP: the name, the card and the address', () => {
  assert.deepEqual(readDhcp(dhcp({ hostname: 'Kitchen-iPhone', requested: '192.168.1.30' })),
    { type: 'request', fromClient: true, mac: PHONE, hostname: 'Kitchen-iPhone', address: '192.168.1.30' });
  const answer = readDhcp(dhcp({ op: 2, type: 5, your: '192.168.1.30', hostname: 'from-the-server' }));
  assert.deepEqual([answer.type, answer.fromClient, answer.address], ['ack', false, '192.168.1.30']);
  assert.equal(readDhcp(dhcp({})).hostname, null);
  assert.equal(readDhcp(Uint8Array.from(Array(300).fill(0))), null); // no magic number
});

test('NetBIOS: only the name of a computer, not of a group', () => {
  assert.deepEqual(readNetbios(netbios('OFFICE-PC', '192.168.1.40')), { name: 'OFFICE-PC', address: '192.168.1.40' });
  assert.equal(readNetbios(netbios('WORKGROUP', '192.168.1.40', { group: true })), null);
  assert.equal(readNetbios(netbios('OFFICE-PC', '192.168.1.40', { use: 0x1d })), null); // another service
});

test('SSDP: what a device says about its software', () => {
  const read = text => readSsdp(Uint8Array.from(bytes(text)));
  assert.deepEqual(read('NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nServer: Linux/4.4 UPnP/1.0 ExampleTV/2\r\n\r\n'),
    { announces: true, server: 'Linux/4.4 UPnP/1.0 ExampleTV/2' });
  assert.deepEqual(read('M-SEARCH * HTTP/1.1\r\nMAN: "ssdp:discover"\r\n\r\n'), { announces: false, server: null });
  assert.equal(read('something else'), null);
});

test('mDNS: text records and service records are read', () => {
  const dns = readDns(dnsAnswer(
    record('Printer._ipp._tcp.local', 16, txt('ty=Example Laser 5', 'rp=ipp')),
    record('Printer._ipp._tcp.local', 33, [0, 0, 0, 0, 2, 119, ...dnsName('printer.local')])));
  assert.deepEqual(dns.answers.map(a => a.value), [['ty=Example Laser 5', 'rp=ipp'], 'printer.local']);
});

test('damaged messages never throw or hang', () => {
  let seed = 5;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  const samples = [[readDhcp, dhcp({ hostname: 'abc', requested: '10.0.0.5' })], [readNetbios, netbios('PC', '10.0.0.5')],
    [readSsdp, Uint8Array.from(bytes('NOTIFY * HTTP/1.1\r\nServer: a\r\n\r\n'))], [readDns, dnsAnswer(record('a.local', 16, txt('model=x')))]];
  for (let i = 0; i < 40000; i++) {
    const [read, original] = samples[i % samples.length];
    const copy = Uint8Array.from(original);
    for (let n = 0; n <= random(4); n++) copy[random(copy.length)] = random(256);
    read(copy.subarray(0, random(copy.length + 1)));
  }
});

test('names cannot hide or reorder text', () => {
  assert.equal(cleanName('  Kitchen\u0000\u202egnp.\u200b  TV\n'), 'Kitchengnp. TV');
  assert.equal(cleanName('x'.repeat(500)).length, 63);
  assert.equal(cleanName('\u0007 '), null);
  assert.equal(cleanName(null), null);
});

/* ---------- map ---------- */
const ME = '192.168.1.20';
const MY_MAC = '00:11:22:00:00:01';
let clock = 0;
const packet = (src, srcMac, dst, dstMac, more = {}) => ({
  seconds: clock++, nanos: 0, length: 100, protocol: 'TCP', src, dst, srcMac, dstMac, srcPort: 5000, dstPort: 443,
  seq: 1, syn: false, ack: true, rst: false, fin: false, payload: new Uint8Array(0), dns: null, ...more,
});
const says = (src, srcMac, more) => packet(src, srcMac, '224.0.0.251', '01:00:5e:00:00:fb', { protocol: 'UDP', srcPort: 5353, dstPort: 5353, ...more });
const talkTo = (address, itsMac, more) => packet(ME, MY_MAC, address, itsMac, more);
const asksForAddress = (hostname, client, requested) => packet('0.0.0.0', client, '255.255.255.255', 'ff:ff:ff:ff:ff:ff',
  { protocol: 'UDP', srcPort: 68, dstPort: 67, dhcp: readDhcp(dhcp({ hostname, client, requested })) });
const mdns = message => ({ dns: { kind: 'mDNS', ...readDns(message) } });
function build(packets) {
  groupConnections(packets);
  const map = buildMap({ packets, own: [ME], loopback: false });
  return { ...map, devices: Object.values(map.nodes).filter(n => n.kind === 'device') };
}

test('the name from DHCP wins over mDNS, and says where it comes from', () => {
  const { devices } = build([
    asksForAddress('Kitchen-iPhone', PHONE, '192.168.1.30'),
    says('192.168.1.30', PHONE, mdns(dnsAnswer(record('other-name.local', 1, ip('192.168.1.30'))))),
    talkTo('192.168.1.30', PHONE),
  ]);
  assert.equal(devices.length, 1);
  assert.equal(devices[0].name, 'Kitchen-iPhone');
  assert.equal(devices[0].nameFrom, 'DHCP');
});

test('mDNS, LLMNR and NetBIOS give names too', () => {
  const name = more => {
    const [device] = build([says('192.168.1.40', PHONE, more), talkTo('192.168.1.40', PHONE)]).devices;
    return [device.name, device.nameFrom];
  };
  const answer = dnsAnswer(record('office.local', 1, ip('192.168.1.40')));
  assert.deepEqual(name(mdns(answer)), ['office', 'mDNS']);
  assert.deepEqual(name({ dns: { kind: 'LLMNR', ...readDns(dnsAnswer(record('office', 1, ip('192.168.1.40')))) } }), ['office', 'LLMNR']);
  assert.deepEqual(name({ netbios: readNetbios(netbios('OFFICE', '192.168.1.40')) }), ['OFFICE', 'NetBIOS']);
  assert.deepEqual(name({}), ['192.168.1.40', null]);
});

test('two devices with the same name stay two devices', () => {
  const other = '00:11:22:00:00:06';
  const map = build([
    asksForAddress('kali', PHONE, '192.168.1.30'), asksForAddress('kali', other, '192.168.1.31'),
    talkTo('192.168.1.30', PHONE), talkTo('192.168.1.31', other),
  ]);
  assert.deepEqual(map.devices.map(d => [d.name, d.ip]).sort(), [['kali', '192.168.1.30'], ['kali', '192.168.1.31']]);
  assert.equal(map.story.filter(e => /data to kali/.test(e.text)).length, 2);
  assert.ok(map.story.every(e => e.sure === 'Sure')); // the devices say these names themselves
});

test('IPv4 and IPv6 of one network card are one device', () => {
  const { devices } = build([asksForAddress('phone', PHONE, '192.168.1.30'), talkTo('192.168.1.30', PHONE), talkTo('fe80::5', PHONE)]);
  assert.deepEqual(devices.map(d => [d.name, d.ip]), [['phone', '192.168.1.30, fe80::5']]);
});

test('a site on a named device is still mentioned', () => {
  const request = { dstPort: 80, payload: Uint8Array.from(bytes('GET / HTTP/1.1\r\nHost: mugglow.test\r\n\r\n')) };
  const { devices } = build([asksForAddress('kali', PHONE, '192.168.1.30'), talkTo('192.168.1.30', PHONE, request)]);
  assert.equal(devices[0].name, 'kali');
  assert.deepEqual(devices[0].sites, ['mugglow.test']);
});

test('the model comes from mDNS, a UPnP description or SSDP, and never from another device', () => {
  const model = (...more) => {
    const device = build([...more, talkTo('192.168.1.50', PHONE)]).devices.find(d => d.ip === '192.168.1.50');
    return [device.model, device.modelFrom];
  };
  const info = text => says('192.168.1.50', PHONE, mdns(dnsAnswer(record('x._device-info._tcp.local', 16, txt(text)))));
  assert.deepEqual(model(info('model=MacBookPro18,1')), ['MacBookPro18,1', 'mDNS']);
  assert.deepEqual(model(info('path=/')), [null, null]);
  const announce = says('192.168.1.50', PHONE, { ssdp: { announces: true, server: 'Linux UPnP/1.0 ExampleTV/2' } });
  assert.deepEqual(model(announce), ['Linux UPnP/1.0 ExampleTV/2', 'SSDP']);
  const xml = '<root><device><friendlyName>Living room &amp; TV</friendlyName><modelName>Example TV 5</modelName></device></root>';
  const description = packet('192.168.1.50', PHONE, ME, MY_MAC, {
    srcPort: 80, dstPort: 5000, payload: Uint8Array.from(bytes(`HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n${xml}`)),
  });
  assert.deepEqual(model(talkTo('192.168.1.50', PHONE, { dstPort: 80, syn: true, ack: false }), description), ['Example TV 5', 'UPnP']);
  const other = says('192.168.1.51', '00:11:22:00:00:07', mdns(dnsAnswer(record('x._device-info._tcp.local', 16, txt('model=Other')))));
  assert.deepEqual(model(other), [null, null]);
});

test('the name of this computer is found by its network card', () => {
  const { nodes } = build([asksForAddress('kali', MY_MAC, ME), talkTo('192.168.1.30', PHONE)]);
  assert.deepEqual([nodes.you.name, nodes.you.deviceName, nodes.you.nameFrom], ['This computer', 'kali', 'DHCP']);
});
