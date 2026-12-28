import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { groupConnections } from '../js/parse/connections.js';
import { openHandshakes } from '../js/parse/deep.js';
import { readCertificate } from '../js/parse/x509.js';
import { buildMap } from '../js/map.js';
import { fromHex, ME, packet, talk } from './helpers.js';

const fixtures = JSON.parse(readFileSync(new URL('./fixtures/tls.json', import.meta.url), 'utf8'));
const rfc = JSON.parse(readFileSync(new URL('./fixtures/rfc9001.json', import.meta.url), 'utf8'));
const lines = name => fixtures[name].chunks.map(([side, hex]) => [side, fromHex(hex)]);
async function open(packets) {
  const connections = groupConnections(packets);
  await openHandshakes(connections);
  return { connections, nodes: Object.values(buildMap({ packets, own: [ME], loopback: false }).nodes) };
}

test('TLS 1.2 shows version, certificate and its dates', async () => {
  const { connections: [c] } = await open(talk('192.0.2.5', 443, lines('tls12')));
  assert.equal(c.server.tls.version, 'TLS 1.2');
  assert.deepEqual(c.server.tls.certificate, {
    names: ['lab.example', '*.lab.example'], issuer: 'lab.example', notBefore: Date.UTC(2024, 0, 1) / 1000, notAfter: Date.UTC(2025, 0, 1) / 1000,
  });
  assert.equal(c.nameFrom, 'TLS');
});

test('in TLS 1.3 the certificate is encrypted', async () => {
  const { connections: [c] } = await open(talk('192.0.2.5', 443, lines('tls13')));
  assert.equal(c.server.tls.version, 'TLS 1.3');
  assert.equal(c.server.tls.certificate, null);
});

test('without the hello of the client the name comes from the certificate, and the map says so', async () => {
  const { nodes } = await open(talk('192.0.2.5', 443, lines('tls12').filter(([side]) => side === 'server')));
  const node = nodes.find(n => n.kind === 'server');
  assert.deepEqual([node.name, node.nameFrom], ['lab.example', 'certificate']);
  assert.match(node.about, /certificate of the server/);
});

test('the site name of a QUIC connection is shown on the map', async () => {
  const { nodes } = await open([packet(ME, '192.0.2.6', 50000, 443, fromHex(rfc.client), { protocol: 'UDP' })]);
  const node = nodes.find(n => n.kind === 'server');
  assert.deepEqual([node.name, node.nameFrom, node.lock], ['example.com', 'QUIC', 'closed']);
});

test('damaged certificates never throw or hang', () => {
  const all = lines('tls12').filter(([side]) => side === 'server').flatMap(([, data]) => [...data]);
  const start = all.findIndex((b, i) => b === 0x30 && all[i + 1] === 0x82 && all[i + 4] === 0x30);
  const original = Uint8Array.from(all.slice(start, start + 4 + (all[start + 2] << 8 | all[start + 3])));
  assert.ok(readCertificate(original));
  let seed = 9;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  for (let i = 0; i < 20000; i++) {
    const copy = Uint8Array.from(original);
    for (let n = 0; n < 4; n++) copy[random(copy.length)] = random(256);
    readCertificate(copy.subarray(0, random(copy.length + 1)));
  }
});
