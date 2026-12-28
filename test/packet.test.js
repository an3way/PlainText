import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodePacket } from '../js/parse/packet.js';
import { readDns } from '../js/parse/dns.js';
import { ipv6Address } from '../js/parse/ip.js';
import { analyze, findOwnAddresses, groupConnections } from '../js/parse/connections.js';
import { CaptureError } from '../js/parse/error.js';

/* ---------- packets built by hand ---------- */
const u16 = value => [value >> 8, value & 255];
const u32 = value => [...u16(value >>> 16), ...u16(value & 0xffff)];
const ip4 = address => address.split('.').map(Number);
const MAC_A = [2, 0, 0, 0, 0, 1];
const MAC_B = [2, 0, 0, 0, 0, 2];

const udp = (from, to, payload = []) => [...u16(from), ...u16(to), ...u16(8 + payload.length), 0, 0, ...payload];
const tcp = (from, to, flags, seq = 0, payload = []) =>
  [...u16(from), ...u16(to), ...u32(seq), ...u32(0), 0x50, flags, 0, 0, 0, 0, 0, 0, ...payload];
const ipv4 = (src, dst, protocol, payload, { fragment = 0 } = {}) =>
  [0x45, 0, ...u16(20 + payload.length), 0, 0, ...u16(fragment), 64, protocol, 0, 0, ...ip4(src), ...ip4(dst), ...payload];
const ipv6 = (next, payload) =>
  [0x60, 0, 0, 0, ...u16(payload.length), next, 64, 0xfe, 0x80, ...Array(13).fill(0), 1, 0x20, 1, 0xd, 0xb8, ...Array(11).fill(0), 2, ...payload];
const ethernet = (type, payload, src = MAC_A, dst = MAC_B) => [...dst, ...src, ...type, ...payload];
const V4 = [0x08, 0x00];
const V6 = [0x86, 0xdd];

const raw = (bytes, linkType = 1) => ({ seconds: 0, nanos: 0, linkType, originalLength: bytes.length, data: Uint8Array.from(bytes) });
const decode = (bytes, linkType) => decodePacket(raw(bytes, linkType));
const SYN = 2, RST = 4, ACK = 16;

const name = text => [...text.split('.').flatMap(l => [l.length, ...Buffer.from(l)]), 0];
const dnsHeader = (questions, answers, response) => [0, 1, response ? 0x81 : 1, 0, ...u16(questions), ...u16(answers), 0, 0, 0, 0];

/* ---------- layers ---------- */
test('Ethernet, IPv4 and UDP; padding is not part of the payload', () => {
  const p = decode([...ethernet(V4, ipv4('192.168.1.20', '192.0.2.1', 17, udp(5000, 6000, [7, 8]))), 0, 0, 0, 0]);
  assert.deepEqual([p.src, p.srcPort, p.dst, p.dstPort, p.protocol], ['192.168.1.20', 5000, '192.0.2.1', 6000, 'UDP']);
  assert.deepEqual([...p.payload], [7, 8]);
  assert.equal(p.srcMac, '02:00:00:00:00:01');
});

test('TCP flags', () => {
  const p = decode(ethernet(V4, ipv4('10.0.0.1', '10.0.0.2', 6, tcp(1234, 443, SYN | ACK, 0xfffffffe))));
  assert.deepEqual([p.syn, p.ack, p.fin, p.rst, p.seq], [true, true, false, false, 0xfffffffe]);
});

test('VLAN tags, loopback, raw IP and Linux "any" all lead to the same packet', () => {
  const ip = ipv4('10.0.0.1', '10.0.0.2', 17, udp(1, 2));
  const files = [
    [ethernet([0x81, 0, 0, 5, ...V4], ip), 1], [[2, 0, 0, 0, ...ip], 0], [ip, 101],
    [[...Array(14).fill(0), ...V4, ...ip], 113], [[...V4, ...Array(18).fill(0), ...ip], 276],
  ];
  for (const [bytes, linkType] of files) assert.equal(decode(bytes, linkType).dstPort, 2, `link type ${linkType}`);
});

test('IPv6 with an extra header', () => {
  const p = decode(ethernet(V6, ipv6(0, [17, 0, 0, 0, 0, 0, 0, 0, ...udp(546, 547)])));
  assert.deepEqual([p.src, p.dst, p.dstPort], ['fe80::1', '2001:db8::2', 547]);
});

test('IPv6 addresses are shortened like in Wireshark', () => {
  const text = groups => ipv6Address(Uint8Array.from(groups.flatMap(u16)));
  assert.equal(text([0, 0, 0, 0, 0, 0, 0, 0]), '::');
  assert.equal(text([0, 0, 0, 0, 0, 0, 0, 1]), '::1');
  assert.equal(text([1, 0, 2, 3, 4, 5, 6, 7]), '1:0:2:3:4:5:6:7');
  assert.equal(text([1, 0, 0, 2, 0, 0, 0, 3]), '1:0:0:2::3');
  assert.equal(text([1, 0, 0, 2, 3, 0, 0, 4]), '1::2:3:0:0:4');
  assert.equal(text([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x201]), '::ffff:192.0.2.1');
});

test('later fragments have no ports', () => {
  const p = decode(ethernet(V4, ipv4('10.0.0.1', '10.0.0.2', 17, udp(1, 2), { fragment: 100 })));
  assert.equal(p.src, '10.0.0.1');
  assert.equal(p.srcPort, undefined);
});

/* ---------- DNS ---------- */
test('DNS question and compressed answer', () => {
  const message = [...dnsHeader(1, 2, true), ...name('www.example.com'), ...u16(1), ...u16(1),
    0xc0, 12, ...u16(5), ...u16(1), ...u32(60), ...u16(6), 3, ...Buffer.from('cdn'), 0xc0, 16,
    0xc0, 45, ...u16(1), ...u16(1), ...u32(60), ...u16(4), 192, 0, 2, 7];
  const p = decode(ethernet(V4, ipv4('10.0.0.1', '10.0.0.2', 17, udp(53, 5000, message))));
  assert.equal(p.dns.kind, 'DNS');
  assert.equal(p.dns.response, true);
  assert.deepEqual(p.dns.questions, [{ name: 'www.example.com', type: 'A' }]);
  assert.deepEqual(p.dns.answers, [
    { name: 'www.example.com', type: 'CNAME', value: 'cdn.example.com' },
    { name: 'cdn.example.com', type: 'A', value: '192.0.2.7' },
  ]);
});

test('extra DNS records are read, and a cut-off message keeps its question', () => {
  const header = dnsHeader(1, 0, true);
  header[11] = 1; // one additional record
  const message = [...header, ...name('a.example'), ...u16(1), ...u16(1), 0xc0, 12, ...u16(1), ...u16(1), ...u32(60), ...u16(4), 192, 0, 2, 7];
  const whole = readDns(Uint8Array.from(message));
  assert.deepEqual(whole.additional, [{ name: 'a.example', type: 'A', value: '192.0.2.7' }]);
  assert.deepEqual(whole.answers, []);
  const cut = readDns(Uint8Array.from(message.slice(0, -1)));
  assert.equal(cut.questions[0].name, 'a.example');
  assert.deepEqual(cut.additional, []);
});

test('DNS names that jump in circles or claim false sizes are rejected', () => {
  const tail = [...u16(1), ...u16(1)];
  assert.equal(readDns(Uint8Array.from([...dnsHeader(1, 0), 0xc0, 12, ...tail])), null);
  assert.equal(readDns(Uint8Array.from([...dnsHeader(1, 0), 1, 97, 0xc0, 12, ...tail])), null);
  assert.equal(readDns(Uint8Array.from([...dnsHeader(1, 0), 60, 97, 0])), null);
  assert.equal(readDns(Uint8Array.from([...dnsHeader(65535, 65535), ...name('a.b'), ...tail])), null);
});

/* ---------- connections ---------- */
const A = '192.168.1.20';
const B = '192.0.2.1';
const send = (src, dst, segment, protocol = 6) => raw(ethernet(V4, ipv4(src, dst, protocol, segment)));

test('the TCP handshake and a reused port', () => {
  const [first, second, ...rest] = groupConnections([
    send(A, B, tcp(5000, 443, SYN, 1)), send(A, B, tcp(5000, 443, SYN, 1)), // the second one is a repeat
    send(B, A, tcp(443, 5000, SYN | ACK, 9)), send(A, B, tcp(5000, 443, ACK, 2)),
    send(A, B, tcp(5000, 443, SYN, 700)), send(B, A, tcp(443, 5000, RST | ACK)),
  ].map(decodePacket));
  assert.equal(rest.length, 0);
  assert.deepEqual([first.packets, first.opened, first.refused], [4, true, false]);
  assert.deepEqual([second.packets, second.opened, second.refused], [2, false, true]);
  assert.deepEqual(first.server, { address: B, port: 443 });
});

test('the server is found even when the recording starts in the middle', () => {
  const [c] = groupConnections([send(B, A, tcp(443, 5000, ACK))].map(decodePacket));
  assert.equal(c.server.address, B);
});

test('the own computer, with all its addresses', () => {
  const packets = [
    send(A, B, udp(1, 2), 17), send('192.0.2.9', A, udp(1, 2), 17), send(A, '224.0.0.251', udp(1, 2), 17),
    raw(ethernet(V6, ipv6(17, udp(1, 2)))),
  ];
  packets[1].data.set([...MAC_A, ...MAC_B]); // comes from the router
  assert.deepEqual(findOwnAddresses(packets.map(decodePacket)), [A, 'fe80::1']);
});

/* ---------- unsupported and damaged ---------- */
test('monitor mode gives a clear message', () => {
  assert.throws(() => analyze([raw([0, 0], 127)]), err => err instanceof CaptureError && /monitor mode/.test(err.message));
  assert.equal(analyze([raw([0, 0], 127), send(A, B, udp(1, 2), 17)]).skipped, 1);
  assert.deepEqual(analyze([]).connections, []);
});

test('randomly damaged packets never throw', () => {
  let seed = 1;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  const query = [...dnsHeader(1, 1, true), ...name('a.example'), ...u16(1), ...u16(1), 0xc0, 12, ...u16(28), ...u16(1), ...u32(1), ...u16(16), ...Array(16).fill(1)];
  const bases = [
    ethernet(V4, ipv4(A, B, 17, udp(53, 53, query))),
    ethernet(V6, ipv6(0, [17, 0, 0, 0, 0, 0, 0, 0, ...udp(5353, 5353, query)])),
    ethernet(V4, ipv4(A, B, 6, tcp(53, 5000, ACK, 1, [0, query.length, ...query]))),
  ];
  for (let i = 0; i < 30000; i++) {
    const copy = [...bases[i % 3]];
    for (let n = 0; n <= random(4); n++) copy[random(copy.length)] = random(256);
    analyze([raw(copy.slice(0, random(copy.length + 1)), [1, 0, 101, 113, 276][random(10)] ?? 1)]);
  }
});
