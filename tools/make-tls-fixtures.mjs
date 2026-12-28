// Makes the TLS test data: real connections between two programs on this computer, with their keys.
// Everything in it is invented. Needs openssl:  node tools/make-tls-fixtures.mjs
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';
import http2 from 'node:http2';
import tls from 'node:tls';
import https from 'node:https';

const folder = mkdtempSync(join(tmpdir(), 'tls-'));
const [keyFile, certFile] = [join(folder, 'key.pem'), join(folder, 'cert.pem')];
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyFile, '-out', certFile,
  '-not_before', '20240101000000Z', '-not_after', '20250101000000Z', '-subj', '/CN=lab.example/O=Invented',
  '-addext', 'subjectAltName=DNS:lab.example,DNS:*.lab.example'], { env: { ...process.env, MSYS_NO_PATHCONV: '1' }, stdio: 'pipe' });
const files = { key: readFileSync(keyFile), cert: readFileSync(certFile) };
rmSync(folder, { recursive: true });

async function record(version, ciphers, isHttp2 = false) {
  const create = isHttp2 ? http2.createSecureServer : https.createServer;
  const server = create({ ...files, minVersion: version, maxVersion: version, ciphers, ALPNProtocols: [isHttp2 ? 'h2' : 'http/1.1'] }, (req, res) => {
    req.resume().on('end', () => {
      res.setHeader('Content-Type', 'text/plain');
      res.end(`Hello from the lab, you asked for ${req.url}\n`);
    });
  });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  const chunks = [];
  // A relay in the middle writes down what crosses the wire.
  const relay = net.createServer(client => {
    const upstream = net.connect(server.address().port, '127.0.0.1');
    client.on('data', data => { chunks.push(['client', data.toString('hex')]); upstream.write(data); });
    upstream.on('data', data => { chunks.push(['server', data.toString('hex')]); client.write(data); });
    client.on('error', () => {}).on('close', () => upstream.destroy());
    upstream.on('error', () => {}).on('close', () => client.destroy());
  });
  await new Promise(done => relay.listen(0, '127.0.0.1', done));
  let keys = '';
  const ask = (path, body) => new Promise((done, fail) => {
    const agent = new https.Agent({ maxCachedSessions: 0 });
    agent.on('keylog', line => { keys += line; });
    const request = https.request({ agent, host: '127.0.0.1', port: relay.address().port, servername: 'lab.example', rejectUnauthorized: false, path, method: 'POST' },
      response => response.resume().on('end', () => setTimeout(done, 100)));
    request.on('error', fail);
    request.end(body);
  });
  const askHttp2 = (path, count) => new Promise((done, fail) => {
    const session = http2.connect(`https://lab.example:${relay.address().port}`, { host: '127.0.0.1', servername: 'lab.example', rejectUnauthorized: false,
      createConnection: () => {
        const socket = tls.connect({ host: '127.0.0.1', port: relay.address().port, servername: 'lab.example', rejectUnauthorized: false, ALPNProtocols: ['h2'] });
        socket.on('keylog', line => { keys += line; });
        return socket;
      } });
    session.on('error', fail);
    let open = count;
    for (let i = 1; i <= count; i++) {
      const stream = session.request({ ':path': `${path}/${i}`, ':method': 'POST', cookie: 'id=not-a-real-session' });
      stream.resume().on('end', () => { if (--open === 0) session.close(() => setTimeout(done, 100)); });
      stream.end('user=demo');
    }
  });
  if (isHttp2) await askHttp2('/page', 3);
  else await ask('/secret-page', 'user=demo&password=not-a-real-password');
  server.close();
  relay.close();
  server.closeAllConnections?.();
  return { keys, chunks };
}

const result = {
  source: 'tools/make-tls-fixtures.mjs, invented data',
  tls13: await record('TLSv1.3', 'TLS_AES_128_GCM_SHA256'),
  tls13_256: await record('TLSv1.3', 'TLS_AES_256_GCM_SHA384'),
  tls12: await record('TLSv1.2', 'ECDHE-RSA-AES128-GCM-SHA256'),
  tls12_256: await record('TLSv1.2', 'ECDHE-RSA-AES256-GCM-SHA384'),
  http2: await record('TLSv1.3', 'TLS_AES_128_GCM_SHA256', true),
  tls13_chacha: await record('TLSv1.3', 'TLS_CHACHA20_POLY1305_SHA256'),
};
writeFileSync(new URL('../test/fixtures/tls.json', import.meta.url), JSON.stringify(result, null, 1) + '\n');
console.log(Object.entries(result).slice(1).map(([name, { keys, chunks }]) => `${name}: ${chunks.length} chunks, ${keys.split('\n').length - 1} keys`).join('\n'));
process.exit();
