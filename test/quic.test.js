import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cryptoFrames, findInitials, initialKeys, openInitial, readQuicHello } from '../js/parse/quic.js';
import { readHello } from '../js/parse/tls.js';
import { splitMessages, readServerHello } from '../js/parse/handshake.js';

const fromHex = text => Uint8Array.from(Buffer.from(text, 'hex'));
const rfc = JSON.parse(readFileSync(new URL('./fixtures/rfc9001.json', import.meta.url), 'utf8'));
const ID = fromHex('8394c8f03e515708');

test('the client packet from RFC 9001 opens and names example.com', async () => {
  const [initial] = findInitials(fromHex(rfc.client));
  assert.deepEqual(initial.connectionId, ID);
  assert.equal((await readQuicHello([fromHex(rfc.client)])).serverName, 'example.com');
});

test('the server packet from RFC 9001 opens with the id of the client', async () => {
  const [initial] = findInitials(fromHex(rfc.server));
  const content = await openInitial(initial, await initialKeys(1, ID, 'server'));
  const [message] = splitMessages(cryptoFrames(content)[0].data); // after an ACK frame
  assert.equal(readServerHello(message.data).version, 'TLS 1.3');
  assert.equal(await openInitial(initial, await initialKeys(1, ID, 'client')), null); // the wrong side
});

test('a changed packet does not open, and damaged ones never throw', async () => {
  const changed = fromHex(rfc.client);
  changed[600] ^= 1;
  assert.equal(await readQuicHello([changed]), null);
  let seed = 3;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  for (let i = 0; i < 400; i++) {
    const copy = fromHex(rfc.client);
    for (let n = 0; n < 3; n++) copy[random(40)] = random(256);
    await readQuicHello([copy.subarray(0, random(copy.length + 1))]);
  }
  for (let i = 0; i < 20000; i++) cryptoFrames(Uint8Array.from({ length: random(40) }, () => random(random(2) ? 8 : 256)));
});

test('the pieces of a hello are joined in any order, across packets', () => {
  const pieces = cryptoFrames(Uint8Array.from([0, 6, 2, 2, 30, 40, 1, 6, 0, 2, 10, 20]));
  assert.deepEqual(pieces.map(p => [p.offset, ...p.data]), [[2, 30, 40], [0, 10, 20]]);
});

test('a hello with the field for hidden names is marked', () => {
  const hello = extensions => Uint8Array.from([1, 0, 0, 0, 3, 3, ...Array(32).fill(0), 0, 0, 2, 0x13, 1, 1, 0, 0, extensions.length, ...extensions]);
  assert.equal(readHello(hello([0xfe, 0x0d, 0, 1, 0])).mayHideName, true);
  assert.equal(readHello(hello([])).mayHideName, false);
});
