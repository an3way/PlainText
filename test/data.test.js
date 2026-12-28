import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync, deflateSync, gzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { groupConnections } from '../js/parse/connections.js';
import { readMessages } from '../js/data/http.js';
import { unpack } from '../js/data/unpack.js';
import { fileName, typeByContent, typeWarning } from '../js/data/files.js';
import { hideSecrets } from '../js/data/secrets.js';
import { decode } from '../js/data/decode.js';
import { buildData, followStream } from '../js/data/table.js';
import { bytes, talk } from './helpers.js';

const join = (...parts) => Uint8Array.from(Buffer.concat(parts.map(p => Buffer.from(p))));
const place = p => ({ time: p.seconds + p.nanos / 1e9, from: p.src, to: p.dst });
const table = packets => buildData(groupConnections(packets), packets, place);
const shown = parts => parts.map(p => p.secret === undefined ? p : '***').join('');

test('several messages in one connection, with chunks and an answer to HEAD', () => {
  const data = bytes('HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\nHTTP/1.1 204 No\r\n\r\n');
  const messages = readMessages(data, { methods: ['HEAD', 'GET', 'GET'] });
  assert.deepEqual(messages.map(m => [m.status, Buffer.from(m.body).toString(), m.complete]), [[200, '', true], [200, 'Wikipedia', true], [204, '', true]]);
});

test('missing or false lengths are noticed and never hang', () => {
  assert.equal(readMessages(bytes('HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\nabc'))[0].complete, false);
  assert.equal(readMessages(bytes('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\nabc'))[0].complete, false);
  assert.equal(readMessages(bytes('HTTP/1.1 200 OK\r\n\r\nabc'), { ended: true })[0].complete, true);
  assert.deepEqual(readMessages(bytes('nothing')), []);
});

test('gzip and deflate are unpacked, a bomb is not', async () => {
  const text = Buffer.from('hello '.repeat(50));
  for (const [encoding, packed] of [['gzip', gzipSync(text)], ['deflate', deflateSync(text)], ['deflate', deflateRawSync(text)], [undefined, text]]) {
    assert.deepEqual(Buffer.from((await unpack(packed, encoding)).data), text, encoding);
  }
  assert.match((await unpack(gzipSync(Buffer.alloc(5e6)), 'gzip', 1e6)).note, /Too big/);
  assert.match((await unpack(text, 'br')).note, /cannot open/);
  assert.match((await unpack(text, 'gzip')).note, /damaged/);
});

const PNG = join([0x89], 'PNG\r\n', [0x1a, 0x0a], Buffer.alloc(5000, 7));

test('a transferred file keeps its content, also when it is packed and split', async () => {
  const packed = gzipSync(PNG);
  const { rows, files } = await table(talk('192.0.2.5', 80, [
    ['client', 'GET /pictures/cat.png?size=1&token=abc123 HTTP/1.1\r\nHost: a.test\r\nCookie: id=77\r\n\r\n'],
    ['server', join(`HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Encoding: gzip\r\nContent-Length: ${packed.length}\r\n\r\n`, packed)],
  ]));
  const [request, answer] = rows;
  assert.equal(request.what, 'GET /pictures/cat.png');
  assert.deepEqual(request.fields, [['size', '1'], ['token', { secret: 'abc123' }]]);
  assert.deepEqual(request.headers[1], ['Cookie', { secret: 'id=77' }]);
  const [file] = answer.files;
  assert.deepEqual([file.name, file.type, file.size, file.isImage, file.warning], ['cat.png', 'image/png', PNG.length, true, null]);
  assert.equal(file.sha256, createHash('sha256').update(PNG).digest('hex'));
  assert.deepEqual(files[file.id], PNG);
});

test('an uploaded file and the fields next to it', async () => {
  const body = join('--XX\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--XX\r\nContent-Disposition: form-data; name="doc"; filename="../../evil.pdf"\r\nContent-Type: application/pdf\r\n\r\n', 'MZ\x90fake', '\r\n--XX--\r\n');
  const { rows: [row] } = await table(talk('192.0.2.5', 80, [['client', join(`POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: ${body.length}\r\n\r\n`, body)]]));
  assert.deepEqual(row.fields, [['note', 'hi']]);
  assert.equal(row.files[0].name, 'evil.pdf');
  assert.match(row.files[0].warning, /says application\/pdf, but the content looks like: program for Windows/);
});

test('types are recognised by content, names are made safe', () => {
  assert.equal(typeByContent(PNG), 'image/png');
  assert.equal(typeWarning('application/vnd.openxmlformats-officedocument.wordprocessingml.document', bytes('PK\x03\x04')), null);
  assert.match(typeWarning('image/png', bytes('<script>')), /does not look like it/);
  assert.equal(fileName('..%2f..%2fetc%2fpasswd'), 'passwd');
  assert.equal(fileName('a\u202egnp.exe'), 'agnp.exe');
  assert.equal(fileName('...'), 'file');
});

test('passwords and tokens are hidden in every kind of text', () => {
  for (const [text, expected] of [
    ['user=sam&password=pw1&x=2', 'user=sam&password=***&x=2'],
    ['{"user": "sam", "accessToken": "ab\\"c", "n": 1}', '{"user": "sam", "accessToken": "***", "n": 1}'],
    ['GET / HTTP/1.1\r\nAuthorization: Basic abc\r\nHost: a\r\n', 'GET / HTTP/1.1\r\nAuthorization: ***\r\nHost: a\r\n'],
    ['USER sam\r\nPASS pw\r\n', 'USER sam\r\nPASS ***\r\n'],
    ['nothing here', 'nothing here'],
  ]) assert.equal(shown(hideSecrets(text)), expected);
});

test('the decoder knows its formats and says that this is not encryption', () => {
  const jwt = [{ alg: 'HS256' }, { sub: 'demo' }].map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.c2ln';
  assert.equal(decode(jwt)[0].kind, 'JWT');
  assert.match(decode(jwt)[0].text, /"sub": "demo"/);
  assert.deepEqual(decode('Basic ZGVtbzpwYXNz').map(r => [r.kind, r.text]), [['Base64', 'demo:pass']]);
  assert.deepEqual(decode('68656c6c6f').filter(r => r.kind === 'Hex').map(r => r.text), ['hello']);
  assert.deepEqual(decode('a%20b%3D1').map(r => r.text), ['a b=1']);
  assert.deepEqual(decode('hello world!'), []);
});

test('follow stream shows both sides in order, without repeated packets', () => {
  const packets = talk('192.0.2.5', 21, [['server', '220 hi\r\n'], ['client', 'USER sam\r\n'], ['server', '331 go\r\n'], ['client', 'PASS pw1\r\n']]);
  packets.push({ ...packets[4] }); // sent again
  const [c] = groupConnections(packets);
  const { talk: lines, isCut } = followStream(c, place);
  assert.deepEqual(lines.map(l => [l.fromClient, shown(l.parts)]), [[false, '220 hi\r\n'], [true, 'USER sam\r\n'], [false, '331 go\r\n'], [true, 'PASS ***\r\n']]);
  assert.equal(isCut, false);
});

test('encrypted connections show who, when and how much, and nothing else', async () => {
  const { rows } = await table(talk('192.0.2.5', 443, [['client', Uint8Array.from([22, 3, 1, 0, 1, 0])], ['server', new Uint8Array(3000)]]));
  assert.equal(rows.length, 1);
  assert.equal(rows[0].what, 'Encrypted connection');
  assert.match(rows[0].note, /without the keys/);
  assert.ok(rows[0].down > rows[0].up);
});
