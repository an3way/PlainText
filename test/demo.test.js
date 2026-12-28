// The published demo recording must show every kind of finding, once each.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readCapture } from '../js/parse/capture.js';
import { analyze } from '../js/parse/connections.js';
import { findProblems } from '../js/detect/index.js';
import { buildMap } from '../js/map.js';

test('the demo recording shows all four problems', () => {
  const data = new Uint8Array(readFileSync(new URL('../samples/demo.pcap', import.meta.url)));
  const traffic = analyze(readCapture(data.buffer).packets);
  const findings = findProblems(traffic);
  assert.deepEqual(findings.map(f => f.kind), ['password', 'portscan', 'dns', 'nohttps']);
  const [password, scan, dns] = findings;
  assert.deepEqual(password.proof.filter(part => part.secret).map(part => part.secret), ['not-a-real-password']);
  assert.match(password.what, /mugglow\.test/);
  assert.match(scan.what, /tried 100 different ports of 10\.0\.0\.2 in 0\.1 seconds/);
  assert.match(dns.what, /^15 long/);
  assert.deepEqual(Object.values(buildMap(traffic, findings).nodes).map(n => n.name), ['This computer', 'mugglow.test']);
});
