// Printers, smart home and phone calls. All content is invented.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { groupConnections } from '../js/parse/connections.js';
import { readMqtt } from '../js/parse/mqtt.js';
import { findPasswords } from '../js/detect/passwords.js';
import { buildData } from '../js/data/table.js';
import { fromALaw, fromMuLaw, readRtp, readSip } from '../js/data/calls.js';
import { bytes, ME, packet, talk } from './helpers.js';

const DEVICE = '192.168.1.9';
const place = p => ({ time: p.seconds + p.nanos / 1e9, from: p.src, to: p.dst });
const table = packets => buildData(groupConnections(packets), packets, place);
const join = (...parts) => Uint8Array.from(Buffer.concat(parts.map(p => Buffer.from(p))));

test('a printed PDF comes out exactly as it was sent, without the printer commands', async () => {
  const pdf = join('%PDF-1.4\n', Buffer.alloc(4000, 0xe5), '\n%%EOF\n');
  const { rows, files } = await table(talk(DEVICE, 9100, [['client', join('\x1b%-12345X@PJL JOB\r\n@PJL ENTER LANGUAGE=PDF\r\n', pdf, '\x1b%-12345X@PJL EOJ\r\n')]]));
  assert.deepEqual(rows.map(r => r.what), ['Document sent to a printer']);
  const [file] = rows[0].files;
  assert.deepEqual([file.name, file.type, file.isImage], ['printed-1.pdf', 'application/pdf', false]);
  assert.equal(file.sha256, createHash('sha256').update(pdf).digest('hex'));
  assert.deepEqual(files[0], pdf);
});

const text = value => [value.length >> 8, value.length & 255, ...bytes(value)];
const mqtt = (first, body) => Uint8Array.from([first, body.length, ...body]);
const connect = mqtt(0x10, [...text('MQTT'), 4, 0xc2, 0, 60, ...text('lamp-app'), ...text('demo'), ...text('not-a-real-password')]);

test('smart home messages are told in plain words, the password stays hidden', async () => {
  const packets = talk(DEVICE, 1883, [
    ['client', connect], ['client', mqtt(0x82, [0, 1, ...text('home/lamp/state'), 0])],
    ['client', mqtt(0x30, [...text('home/lamp/set'), ...bytes('ON')])], ['server', mqtt(0x32, [...text('home/lamp/state'), 0, 7, ...bytes('on')])],
  ]);
  const { rows } = await table(packets);
  assert.deepEqual(rows.map(r => [r.what, r.text?.join('')]), [
    ['Smart home: lamp-app signs in', undefined], ['Smart home: wants to hear about home/lamp/state', undefined],
    ['Smart home: order to home/lamp/set', 'ON'], ['Smart home: news from home/lamp/state', 'on'],
  ]);
  assert.deepEqual(rows[0].fields, [['user', 'demo'], ['password', { secret: 'not-a-real-password' }]]);
  const [finding] = findPasswords({ packets, connections: groupConnections(packets) });
  assert.match(finding.proof[0], /^MQTT/);
});

const RING = '192.168.1.8';
const sip = (first, more = '', body = '') => bytes(`${first}\r\nCall-ID: abc\r\nFrom: "Ada" <sip:ada@lab.test>;tag=1\r\nTo: <sip:bob@lab.test>\r\nCSeq: 1 ${more || 'INVITE'}\r\n\r\n${body}`);
const sdp = (address, port, way = 'RTP/AVP') => `v=0\r\nc=IN IP4 ${address}\r\nm=audio ${port} ${way} 0\r\n`;
const rtp = (sequence, value) => Uint8Array.from([0x80, 0, 0, sequence, 0, 0, (sequence * 160) >> 8, (sequence * 160) & 255, 0, 0, 0, 1, ...Array(160).fill(value)]);
const udp = (from, to, payload, a = 5060, b = 5060) => packet(from, to, a, b, payload, { protocol: 'UDP' });
const call = way => [
  udp(ME, RING, sip('INVITE sip:bob@lab.test SIP/2.0', '', sdp(ME, 4000, way))), udp(RING, ME, sip('SIP/2.0 200 OK', '', sdp(RING, 4002, way))),
  udp(ME, RING, rtp(0, 0x80), 4000, 4002), udp(ME, RING, rtp(2, 0x80), 4000, 4002), udp(ME, RING, rtp(1, 0x00), 4000, 4002), // in the wrong order
  udp(RING, ME, sip('BYE sip:ada@lab.test SIP/2.0', 'BYE')),
];

test('a call without encryption can be heard, with the packets in the right order', async () => {
  const { rows, sounds } = await table(call());
  const row = rows.find(r => r.what.startsWith('Phone call'));
  assert.match(row.what, /^Phone call, Ada to bob@lab\.test, 0 s$/);
  const wav = new DataView(sounds[row.sound].buffer);
  assert.equal(wav.byteLength, 44 + 480 * 2);
  assert.deepEqual([0, 160, 320].map(i => wav.getInt16(44 + i * 2, true)), [32124, -32124, 32124]);
});

test('an encrypted call says so and cannot be played', async () => {
  const { rows, sounds } = await table(call('RTP/SAVP'));
  assert.equal(sounds.length, 0);
  assert.match(rows.find(r => r.what.startsWith('Phone call')).note, /encrypted \(SRTP\)/);
});

test('G.711 values from the ITU tables', () => {
  assert.deepEqual([0x00, 0x80, 0x7f, 0xff, 0xf0].map(fromMuLaw).map(Number).map(v => v + 0), [-32124, 32124, 0, 0, 120]);
  assert.deepEqual([0xd5, 0x55, 0xaa, 0x2a].map(fromALaw), [8, -8, 32256, -32256]);
});

test('damaged messages never throw or hang', () => {
  let seed = 5;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  for (let i = 0; i < 20000; i++) {
    const copy = Uint8Array.from(connect);
    copy[random(copy.length)] = random(256);
    readMqtt(copy.subarray(0, random(copy.length + 1)));
    const noise = Uint8Array.from({ length: random(40) }, () => random(256));
    readMqtt(noise);
    readRtp(noise);
    readSip(noise);
  }
});
