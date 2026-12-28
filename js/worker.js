// Runs in the background, so a big file does not freeze the page.
import { readCapture, summarize } from './parse/capture.js';
import { analyze } from './parse/connections.js';
import { CaptureError } from './parse/error.js';
import { findProblems } from './detect/index.js';
import { buildMap } from './map.js';

const MAX_FILE_SIZE = 300 * 1024 * 1024;

onmessage = async ({ data: file }) => {
  try {
    if (file.size > MAX_FILE_SIZE) throw new CaptureError('This file is too big. The limit is 300 MB.');
    const capture = readCapture(await file.arrayBuffer());
    if (capture.packets.length === 0) throw new CaptureError('There are no packets in this file.');
    const traffic = analyze(capture.packets);
    postMessage({
      summary: { ...summarize(capture), connections: traffic.connections.length, loopback: traffic.loopback, skipped: traffic.skipped },
      map: buildMap(traffic, findProblems(traffic)),
    });
  } catch (err) {
    if (!(err instanceof CaptureError)) console.error(err);
    postMessage({ error: err instanceof CaptureError ? err.message : 'This file could not be read.' });
  }
};
