import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readCapture, summarize } from '../js/parse/capture.js';
import { CaptureError } from '../js/parse/error.js';

/* ---------- small files built by hand ---------- */
const u16 = (value, le) => { const b = Buffer.alloc(2); le ? b.writeUInt16LE(value) : b.writeUInt16BE(value); return b; };
const u32 = (value, le) => { const b = Buffer.alloc(4); le ? b.writeUInt32LE(value) : b.writeUInt32BE(value); return b; };
const join = (...parts) => Buffer.concat(parts.map(p => Buffer.from(p)));
const read = bytes => readCapture(new Uint8Array(bytes).buffer);

const pcapHeader = (le = true, magic = 0xa1b2c3d4, linkType = 1) =>
  join(u32(magic, le), u16(2, le), u16(4, le), u32(0, le), u32(0, le), u32(262144, le), u32(linkType, le));
const pcapPacket = (seconds, fraction, data, { le = true, length = data.length, original = data.length } = {}) =>
  join(u32(seconds, le), u32(fraction, le), u32(length, le), u32(original, le), data);

function block(type, content, le = true) {
  const body = join(content, Buffer.alloc((4 - content.length % 4) % 4));
  const total = u32(body.length + 12, le);
  return join(u32(type, le), total, body, total);
}
const section = (le = true) => block(0x0a0d0d0a, join(u32(0x1a2b3c4d, le), u16(1, le), u16(0, le), Buffer.alloc(8, 0xff)), le);
const card = (options = [], le = true, linkType = 1, snap = 0) => block(1, join(u16(linkType, le), u16(0, le), u32(snap, le), options), le);
const option = (code, data, le = true) => join(u16(code, le), u16(data.length, le), data, Buffer.alloc((4 - data.length % 4) % 4));
function packet(units, data, { le = true, index = 0, length = data.length } = {}) {
  return block(6, join(u32(index, le), u32(Number(units >> 32n), le), u32(Number(units & 0xffffffffn), le), u32(length, le), u32(data.length, le), data), le);
}
const time = p => [p.seconds, p.nanos];

/* ---------- pcap ---------- */
for (const le of [true, false]) {
  test(`pcap, ${le ? 'little' : 'big'} endian, micro and nanoseconds`, () => {
    const micro = read(join(pcapHeader(le), pcapPacket(1700000000, 123456, [1, 2, 3], { le, original: 90 })));
    assert.equal(micro.format, 'pcap');
    assert.equal(micro.warning, null);
    assert.deepEqual(time(micro.packets[0]), [1700000000, 123456000]);
    assert.deepEqual([...micro.packets[0].data], [1, 2, 3]);
    assert.equal(micro.packets[0].originalLength, 90);
    assert.equal(micro.packets[0].linkType, 1);
    const nano = read(join(pcapHeader(le, 0xa1b23c4d), pcapPacket(5, 123456789, [9], { le })));
    assert.deepEqual(time(nano.packets[0]), [5, 123456789]);
  });
}

test('a capture without packets is valid', () => {
  const summary = summarize(read(pcapHeader()));
  assert.equal(summary.count, 0);
  assert.equal(summary.startMs, null);
});

test('a cut-off pcap keeps the packets before the cut', () => {
  const file = join(pcapHeader(), pcapPacket(1, 0, [1, 2]), pcapPacket(2, 0, [3, 4]));
  const result = read(file.subarray(0, file.length - 1));
  assert.equal(result.packets.length, 1);
  assert.match(result.warning, /ends in the middle/);
});

test('an impossible packet length is an error', () => {
  assert.throws(() => read(join(pcapHeader(), pcapPacket(1, 0, [1], { length: 0xffffffff }))), CaptureError);
  assert.throws(() => read(join(pcapHeader(), pcapPacket(1, 0, [1], { length: 1000 }))), CaptureError);
});

/* ---------- pcapng ---------- */
for (const le of [true, false]) {
  test(`pcapng, ${le ? 'little' : 'big'} endian`, () => {
    const file = join(section(le), card([], le), block(5, [0, 0, 0, 0], le), packet(1700000000123456n, [1, 2, 3], { le }));
    const { format, packets, warning } = read(file);
    assert.equal(format, 'pcapng');
    assert.equal(warning, null);
    assert.equal(packets.length, 1);
    assert.deepEqual(time(packets[0]), [1700000000, 123456000]);
    assert.deepEqual([...packets[0].data], [1, 2, 3]);
  });
}

test('pcapng clock options: nanoseconds, power of two, offset', () => {
  const offset = Buffer.alloc(8);
  offset.writeBigInt64LE(100n);
  const { packets } = read(join(section(),
    card(option(9, [9])), card(option(9, [0x81])), card(option(14, offset)),
    packet(7000000001n, [1], { index: 0 }), packet(5n, [1], { index: 1 }), packet(1500000n, [1], { index: 2 })));
  assert.deepEqual(packets.map(time), [[7, 1], [2, 500000000], [101, 500000000]]);
});

test('pcapng simple packets have no time and respect the snap length', () => {
  const { packets } = read(join(section(), card([], true, 1, 2), block(3, join(u32(4, true), [1, 2]))));
  assert.deepEqual([...packets[0].data], [1, 2]);
  assert.equal(packets[0].seconds, null);
});

test('a new pcapng section starts its own list of network cards', () => {
  const file = join(section(), card(), packet(1n, [1]), section(false), card([], false, 0), packet(2n, [2], { le: false }));
  assert.deepEqual(read(file).packets.map(p => p.linkType), [1, 0]);
});

test('damaged pcapng blocks are errors and never loop', () => {
  const start = join(section(), card());
  const zeroLength = join(u32(6, true), u32(0, true), u32(0, true));
  assert.throws(() => read(join(start, zeroLength)), CaptureError);
  assert.throws(() => read(join(start, packet(1n, [1], { length: 5000 }))), CaptureError);
  assert.throws(() => read(join(start, packet(1n, [1], { index: 7 }))), CaptureError);
});

/* ---------- other files ---------- */
test('files that are not captures give a clear message', () => {
  assert.throws(() => read([]), /empty/);
  assert.throws(() => read([1]), /not a network capture/);
  assert.throws(() => read(Buffer.from('<html>hello</html>')), /not a network capture/);
  assert.throws(() => read([0x1f, 0x8b, 8, 0]), /compressed/);
});

test('randomly damaged files only ever give a CaptureError', () => {
  let seed = 1;
  const random = max => (seed = seed * 16807 % 2147483647) % max;
  const files = [
    join(pcapHeader(), ...Array.from({ length: 5 }, (_, i) => pcapPacket(i, 0, [1, 2, 3, 4]))),
    join(section(), card(option(9, [9])), ...Array.from({ length: 5 }, (_, i) => packet(BigInt(i), [1, 2, 3, 4]))),
  ];
  for (let i = 0; i < 20000; i++) {
    const copy = Buffer.from(files[i % 2]);
    for (let n = 0; n <= random(4); n++) copy[random(copy.length)] = random(256);
    try {
      summarize(read(copy.subarray(0, random(copy.length + 1))));
    } catch (err) {
      if (!(err instanceof CaptureError)) throw err;
    }
  }
});

test('the summary uses the earliest and latest packet, even out of order', () => {
  const summary = summarize(read(join(pcapHeader(), pcapPacket(10, 0, [1]), pcapPacket(8, 500000, [1]), pcapPacket(12, 0, [1]))));
  assert.equal(summary.count, 3);
  assert.equal(summary.startMs, 8500);
  assert.equal(summary.duration, 3.5);
});
