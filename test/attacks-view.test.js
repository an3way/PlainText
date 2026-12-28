// How findings look on the map: doors for a port scan and cards for readable data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readCapture } from '../js/parse/capture.js';
import { analyze } from '../js/parse/connections.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';
import { flyingCards, portWalls } from '../js/attacks.js';
import { sample } from '../js/sample.js';

function demo() {
  const data = new Uint8Array(readFileSync(new URL('../samples/demo.pcap', import.meta.url)));
  const traffic = analyze(readCapture(data.buffer).packets);
  return { ...buildMap(traffic, findProblems(traffic)), speed: 1 };
}

test('the scan in the demo is a wall of 100 doors, and only port 80 is open', () => {
  const [wall, ...others] = portWalls(demo());
  assert.equal(others.length, 0);
  assert.equal(wall.doors.length, 100);
  assert.deepEqual(wall.doors.filter(door => door.open).map(door => door.port), [80]);
  const times = wall.doors.map(door => door.time);
  assert.deepEqual(times, [...times].sort((a, b) => a - b));
  assert.ok(times.at(-1) - wall.at > 1, 'a scan of 0.1 seconds is slowed down');
});

test('a slow scan keeps its own times', () => {
  const [wall] = portWalls(sample);
  assert.equal(wall.node, 'you');
  assert.equal(wall.doors.length, 24);
  assert.ok(Math.abs(wall.doors.at(-1).time - (36 + 23 * 0.12)) < 0.001);
});

test('with too many ports the open ones stay', () => {
  const ask = i => ({ time: i / 1000, from: 'you', to: 'n0', src: 'a', dst: 'b', dstPort: i + 1, finding: 'f0', info: `Asks to connect to port ${i + 1}` });
  const packets = Array.from({ length: 1000 }, (_, i) => ask(i));
  packets.push({ time: 1.2, from: 'n0', to: 'you', src: 'b', dst: 'a', srcPort: 778, info: 'Agrees to connect' });
  const [{ doors }] = portWalls({ packets, findings: { f0: { kind: 'portscan' } }, speed: 1 });
  assert.ok(doors.length <= 121);
  assert.deepEqual(doors.filter(door => door.open).map(door => door.port), [778]);
});

test('cards show what can be read, but never the password', () => {
  const cards = flyingCards(demo());
  const texts = cards.map(card => card.text);
  assert.ok(texts.includes('password ••••••'));
  assert.ok(texts.includes('GET /'));
  assert.ok(texts.some(text => text.length === 20 && text.endsWith('…')));
  assert.ok(!JSON.stringify(texts).includes('not-a-real'));
});

test('without findings there is nothing to draw', () => {
  const data = { packets: sample.packets, findings: {}, speed: 1 };
  assert.deepEqual(portWalls(data), []);
  assert.deepEqual(flyingCards(data), []);
});
