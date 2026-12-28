// Runs in the background, so a big file does not freeze the page. It keeps the decoded recording
// and the found files, and sends only what the page asks for.
import { buildTalks } from './analyst/talks.js';
import { compare, takeSnapshot } from './compare.js';
import { buildData, followStream } from './data/table.js';
import { readKeys } from './decrypt/keys.js';
import { decryptAll } from './decrypt/tls.js';
import { findProblems } from './detect/index.js';
import { readMakers } from './makers.js';
import { buildMap } from './map.js';
import { readCapture, summarize } from './parse/capture.js';
import { analyze } from './parse/connections.js';
import { openHandshakes } from './parse/deep.js';
import { CaptureError } from './parse/error.js';

const MAX_FILE_SIZE = 300 * 1024 * 1024;
const MAX_KEYS_SIZE = 20 * 1024 * 1024;

let traffic = null;
let place = null;
let files = [];
let sounds = [];

// Loaded only when a file is opened. Without the list everything else still works.
async function loadMakers() {
  try {
    const response = await fetch(new URL('../vendor/ieee/makers.txt', import.meta.url));
    if (!response.ok) throw new Error(`Status ${response.status}`);
    return readMakers(await response.text());
  } catch (err) {
    console.error(err);
    return null;
  }
}

async function read(file) {
  if (file.size > MAX_FILE_SIZE) throw new CaptureError('This file is too big. The limit is 300 MB.');
  const capture = readCapture(await file.arrayBuffer());
  if (capture.packets.length === 0) throw new CaptureError('There are no packets in this file.');
  const result = analyze(capture.packets);
  await openHandshakes(result.connections);
  return { capture, result };
}

// The tables that change when keys are added.
async function tables() {
  const data = await buildData(traffic.connections, traffic.packets, place);
  ({ files, sounds } = data);
  return { data: data.rows, talks: buildTalks(traffic.connections, place) };
}

const JOBS = {
  async open({ file }) {
    const { capture, result } = await read(file);
    traffic = result;
    traffic.makers = await loadMakers();
    const { place: placeOf, ...map } = buildMap(traffic, findProblems(traffic));
    place = placeOf;
    return {
      summary: { ...summarize(capture), connections: traffic.connections.length, loopback: traffic.loopback, skipped: traffic.skipped },
      map: { ...map, ...await tables() },
    };
  },
  async keys({ file }) {
    if (file.size > MAX_KEYS_SIZE) throw new CaptureError('This file is too big for a key file.');
    const keys = readKeys(await file.text());
    if (!keys.size) throw new CaptureError('There are no TLS keys in this file. Browsers write it if SSLKEYLOGFILE is set.');
    for (const c of traffic.connections) delete c.plain;
    return { result: await decryptAll(traffic.connections, keys), ...await tables() };
  },
  async compare({ file }) {
    const { result } = await read(file);
    return compare(takeSnapshot({ ...result, makers: traffic.makers }), takeSnapshot(traffic));
  },
  follow: ({ id }) => followStream(traffic.connections[id], place),
  file: ({ id }) => files[id],
  sound: ({ id }) => sounds[id],
};

onmessage = async ({ data: { number, job, ...request } }) => {
  try {
    postMessage({ number, answer: await JOBS[job](request) });
  } catch (err) {
    if (!(err instanceof CaptureError)) console.error(err);
    postMessage({ number, error: err instanceof CaptureError ? err.message : 'This file could not be read.' });
  }
};
