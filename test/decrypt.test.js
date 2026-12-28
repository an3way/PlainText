import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { groupConnections } from '../js/parse/connections.js';
import { openHandshakes } from '../js/parse/deep.js';
import { readKeys } from '../js/decrypt/keys.js';
import { decryptAll } from '../js/decrypt/tls.js';
import { createHeaderReader } from '../js/decrypt/hpack.js';
import { readHttp2 } from '../js/decrypt/http2.js';
import { buildData } from '../js/data/table.js';
import { fromHex, talk } from './helpers.js';

const load = name => JSON.parse(readFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), 'utf8'));
const fixtures = load('tls');
async function open({ chunks, keys }, keyText = keys) {
  const connections = groupConnections(talk('192.0.2.5', 443, chunks.map(([side, hex]) => [side, fromHex(hex)])));
  await openHandshakes(connections);
  const result = await decryptAll(connections, readKeys(keyText));
  const { rows } = await buildData(connections, [], p => ({ time: p.seconds, from: p.src, to: p.dst }));
  return { result, rows, c: connections[0] };
}
const textOf = row => row.text.map(part => part.secret ?? part).join('');

test('the connection from RFC 8448 opens with its keys', async () => {
  const { c } = await open(load('rfc8448'));
  const expected = Uint8Array.from({ length: 50 }, (_, i) => i); // both sides send the numbers 0 to 49
  assert.deepEqual(c.plain.client.data, expected);
  assert.deepEqual(c.plain.server.data, expected);
});

for (const name of ['tls13', 'tls13_256', 'tls12', 'tls12_256']) {
  test(`a real HTTPS conversation opens: ${name}`, async () => {
    const { result, rows } = await open(fixtures[name]);
    assert.equal(result.opened, 1);
    assert.deepEqual(rows.map(r => [r.what, r.encryption]), [['POST /secret-page', 'Decrypted with your keys'], ['Answer 200, text/plain', 'Decrypted with your keys']]);
    assert.equal(textOf(rows[1]), 'Hello from the lab, you asked for /secret-page\n');
    const sent = JSON.stringify(rows[0]);
    assert.ok(!sent.replace(/\{"secret":"[^"]*"\}/g, '').includes('not-a-real-password'));
  });
}

test('without keys, with keys of another connection or with a wrong key nothing opens', async () => {
  const wrong = fixtures.tls13.keys.replace(/[0-9a-f]{4}$/gm, 'ffff');
  for (const [keys, problem] of [['', 'no key'], [fixtures.tls12.keys, 'no key'], [wrong, 'nothing opened']]) {
    const { result, rows, c } = await open(fixtures.tls13, keys);
    assert.equal(result[problem], 1, problem);
    assert.equal(c.plain, undefined);
    assert.match(rows[0].note, /without the keys/);
  }
});

test('ChaCha20 is not supported, and this is said', async () => {
  assert.equal((await open(fixtures.tls13_chacha)).result['unsupported cipher'], 1);
});

test('HTTP/2 with several requests at once', async () => {
  const { rows } = await open(fixtures.http2);
  assert.deepEqual(rows.filter(r => r.isRequest).map(r => r.what).sort(), ['POST /page/1', 'POST /page/2', 'POST /page/3']);
  const answers = rows.filter(r => !r.isRequest).map(textOf).sort();
  assert.deepEqual(answers, [1, 2, 3].map(i => `Hello from the lab, you asked for /page/${i}\n`));
  assert.ok(rows[0].headers.some(([name, value]) => name === 'cookie' && value.secret === 'id=not-a-real-session'));
});

test('HPACK: the requests from RFC 7541, C.4, which build on each other', () => {
  const read = createHeaderReader();
  const blocks = ['828684418cf1e3c2e5f23a6ba0ab90f4ff', '828684be5886a8eb10649cbf', '828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf'];
  const [first, second, third] = blocks.map(block => Object.fromEntries(read(fromHex(block))));
  assert.deepEqual(first, { ':method': 'GET', ':scheme': 'http', ':path': '/', ':authority': 'www.example.com' });
  assert.equal(second['cache-control'], 'no-cache');
  assert.deepEqual([third[':authority'], third['custom-key']], ['www.example.com', 'custom-value']);
});

test('damaged input never throws or hangs', async () => {
  let seed = 11;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  const noise = max => Uint8Array.from({ length: random(max) }, () => random(256));
  for (let i = 0; i < 5000; i++) {
    createHeaderReader()(noise(60));
    readHttp2(noise(200), noise(200));
  }
  for (let i = 0; i < 40; i++) {
    const { chunks, keys } = fixtures[i % 2 ? 'tls13' : 'tls12'];
    await open({ keys, chunks: chunks.map(([side, hex]) => {
      const data = [...hex.match(/../g)];
      for (let n = 0; n < 3; n++) data[random(data.length)] = 'a7';
      return [side, data.join('')];
    }) });
  }
});
