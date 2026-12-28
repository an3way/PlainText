// The story must be short, in order, and never claim more than the packets show.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readCapture } from '../js/parse/capture.js';
import { analyze, groupConnections } from '../js/parse/connections.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';

const ME = '192.168.1.20';
const SITE = '192.0.2.80';

let clock = 1000;
let port = 40000;
const packet = (src, dst, srcPort, dstPort, more = {}) => ({
  seconds: Math.floor(clock), nanos: Math.round(clock % 1 * 1e9), length: 60, protocol: 'TCP', src, dst, srcPort, dstPort,
  seq: 1, syn: false, ack: true, rst: false, fin: false, payload: new Uint8Array(0), dns: null, ...more,
});
const text = data => ({ payload: Uint8Array.from(Buffer.from(data, 'latin1')), length: 60 + data.length });

// A short connection: SYN, SYN-ACK, ACK and one packet with `size` bytes from the server.
function connect(address, { size = 500, serverPort = 443, at = clock } = {}) {
  clock = at;
  const p = port++;
  return [
    packet(ME, address, p, serverPort, { syn: true, ack: false }), packet(address, ME, serverPort, p, { syn: true }),
    packet(ME, address, p, serverPort), packet(address, ME, serverPort, p, { length: size }),
  ];
}
const lookUp = (name, address, at = clock) => {
  clock = at;
  return packet('192.168.1.1', ME, 53, 5000, {
    protocol: 'UDP', dns: { kind: 'DNS', response: true, failed: false, questions: [{ name, type: 'A' }], answers: [{ name, type: 'A', value: address }], additional: [] },
  });
};

function tell(packets, { loopback = false } = {}) {
  clock = 1000;
  const traffic = { packets, connections: groupConnections(packets), own: loopback ? ['127.0.0.1'] : [ME], loopback };
  return storyOf(traffic);
}
const storyOf = traffic => buildMap(traffic, findProblems(traffic)).story;
const about = (story, pattern) => story.filter(e => pattern.test(e.text));

test('the demo is told in five events', () => {
  const data = new Uint8Array(readFileSync(new URL('../samples/demo.pcap', import.meta.url)));
  const story = storyOf(analyze(readCapture(data.buffer).packets));
  assert.deepEqual(story.map(e => [Math.floor(e.at), e.sure, e.text]), [
    [0, 'Sure', 'This computer connected to mugglow.test'],
    [0, 'Sure', 'This computer opened a page on mugglow.test without encryption'],
    [4, 'Likely', 'This computer signed in to mugglow.test without encryption'],
    [9, 'Sure', 'This computer tried 100 ports of mugglow.test'],
    [14, 'Sure', 'This computer looked up 15 long, random-looking names'],
  ]);
  for (const e of story) {
    assert.ok(e.packets.length > 0 && e.node, e.text);
    assert.match(e.basis, /10\.0\.0\.2, .*port.*, \d+ packets?, /);
  }
  assert.match(story[0].basis, /^10\.0\.0\.2, port 80, /); // only the first connection, not the scan
  assert.ok(!JSON.stringify(story).includes('not-a-real-password'));
});

test('normal traffic: connections in order, no alarms and no guesses about people', () => {
  const story = tell([
    lookUp('news.example', SITE, 1000), ...connect(SITE, { at: 1001 }), ...connect('192.0.2.81', { at: 1003 }),
  ]);
  assert.deepEqual(about(story, /connected/).map(e => e.text), ['This computer connected to news.example', 'This computer connected to 192.0.2.81']);
  assert.ok(story.every((e, i) => i === 0 || e.at >= story[i - 1].at));
  assert.equal(about(story, /user|person|watch|without encryption|ports of/i).length, 0);
});

test('no packets, or none that belong to a device, give an empty story', () => {
  assert.deepEqual(tell([]), []);
  assert.deepEqual(tell([{ seconds: 0, nanos: 0, length: 42, protocol: 'ARP', srcMac: 'a', dstMac: 'b' }]), []);
});

test('a name from DNS needs two signs to be likely', () => {
  const start = gap => about(tell([lookUp('news.example', SITE, 1000), ...connect(SITE, { at: 1000 + gap })]), /connected to news/)[0].sure;
  assert.equal(start(1), 'Likely'); // asked for the name, and connected right after
  assert.equal(start(300), 'Guess'); // only the lookup
});

test('connections on a timer: a regular time is a guess, a regular size as well is likely', () => {
  const every = (gaps, sizes) => {
    let at = 1000;
    return about(tell(gaps.flatMap((gap, i) => connect(SITE, { at: at += gap, size: sizes[i % sizes.length] }))), /about every/);
  };
  const same = every([60, 60, 61, 59, 60, 60], [500, 510]);
  assert.equal(same[0].text, 'This computer contacted 192.0.2.80 about every 60 seconds, which looks automatic');
  assert.equal(same[0].sure, 'Likely');
  assert.equal(every([60, 60, 61, 59, 60, 60], [500, 9000])[0].sure, 'Guess');
  assert.equal(every([60, 5, 200, 31, 90, 12], [500]).length, 0);
  assert.equal(every([60, 60, 60], [500]).length, 0); // too few to call it a pattern
});

test('large transfers: the amount is sure, the reason is only a guess', () => {
  const flow = (count, gap, { up = false } = {}) => [
    ...connect(SITE, { at: 1000 }),
    ...Array.from({ length: count }, () => {
      clock += gap;
      return up ? packet(ME, SITE, port - 1, 443, { length: 1400 }) : packet(SITE, ME, 443, port - 1, { length: 1400 });
    }),
  ];
  const [quick] = about(tell(flow(2000, 0.001)), /received/);
  assert.equal(quick.text, 'This computer received 2.8 MB from 192.0.2.80');
  assert.equal(quick.sure, 'Sure');
  const [steady] = about(tell(flow(2000, 0.02)), /steady/);
  assert.match(steady.text, /^A large, steady download from 192\.0\.2\.80, 2\.8 MB\. It could be a video or a file$/);
  assert.equal(steady.sure, 'Guess');
  assert.equal(about(tell(flow(2000, 0.001, { up: true })), /sent 2\.8 MB to/).length, 1);
  assert.equal(about(tell(flow(300, 0.001)), /received|sent/).length, 0);
});

test('a password without a clear answer is not called a sign-in', () => {
  const login = status => tell([
    ...connect(SITE, { serverPort: 80 }).slice(0, 3),
    packet(ME, SITE, port - 1, 80, text('POST /login HTTP/1.1\r\nHost: old.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 23\r\n\r\nuser=sam&password=pw123')),
    ...status ? [packet(SITE, ME, 80, port - 1, text(`HTTP/1.1 ${status} X\r\n\r\n`))] : [],
  ]);
  assert.equal(about(login(200), /signed in to old\.example/)[0].sure, 'Likely');
  for (const story of [login(401), login(null)]) {
    assert.equal(about(story, /signed in/).length, 0);
    assert.equal(about(story, /sent a password to old\.example without encryption/).length, 1);
  }
});

test('similar events become one, and the story never has more than 12', () => {
  const packets = [];
  for (let i = 1; i <= 40; i++) {
    packets.push(...connect(`192.0.2.${i}`, { serverPort: 80 }).slice(0, 3));
    packets.push(packet(ME, `192.0.2.${i}`, port - 1, 80, text(`GET / HTTP/1.1\r\nHost: site${i}.example\r\n\r\n`)));
    packets.push(packet(`192.0.2.${i}`, ME, 80, port - 1, text('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n')));
    clock += 1;
  }
  const story = tell(packets);
  assert.ok(story.length <= 12, `${story.length} events`);
  assert.equal(about(story, /opened pages on 40 sites without encryption/).length, 1);
  assert.equal(about(story, /connected to/).length, 3);
  assert.equal(about(story, /exchanged data with 37 more/).length, 1);
});

test('events point to their own packets', () => {
  const packets = [...connect(SITE), ...connect('192.0.2.81', { at: 1010 })];
  const [first, second] = about(tell(packets), /connected/);
  assert.deepEqual(first.packets, [0, 1, 2, 3]);
  assert.deepEqual(second.packets, [4, 5, 6, 7]);
});

test('connected means that the other side agreed', () => {
  const knock = answer => tell([packet(ME, SITE, 45000, 22, { syn: true, ack: false }), ...answer ? [packet(SITE, ME, 22, 45000, answer)] : []])[0].text;
  assert.equal(knock({ syn: true }), 'This computer connected to 192.0.2.80');
  assert.equal(knock({ rst: true }), 'This computer tried to connect to 192.0.2.80, but was refused');
  assert.equal(knock(null), 'This computer tried to reach 192.0.2.80, but got no answer');
});

test('inside one computer the story speaks about programs', () => {
  const local = (from, to, more) => packet('127.0.0.1', '127.0.0.1', from, to, more);
  const story = tell([local(50000, 8080, { syn: true, ack: false }), local(8080, 50000, { syn: true })], { loopback: true });
  assert.equal(story[0].text, 'A program on this computer connected to Port 8080 (TCP)');
  assert.equal(story[0].sure, 'Sure'); // the port number is in every packet
  const steady = Array.from({ length: 2000 }, () => {
    clock += 0.02;
    return local(8080, 50000, { length: 1400 });
  });
  clock = 1000;
  steady.unshift(local(50000, 8080, { syn: true, ack: false })); // shows which side is the server
  const [transfer] = about(tell(steady, { loopback: true }), /2\.8 MB/);
  assert.equal(transfer.text, 'A program on this computer received 2.8 MB from Port 8080 (TCP)');
});
