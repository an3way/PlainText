// Runs in the background, so a big file does not freeze the page.
import { readCapture, summarize } from './parse/capture.js';
import { CaptureError } from './parse/error.js';

const MAX_FILE_SIZE = 300 * 1024 * 1024;

onmessage = async ({ data: file }) => {
  try {
    if (file.size > MAX_FILE_SIZE) throw new CaptureError('This file is too big. The limit is 300 MB.');
    postMessage({ summary: summarize(readCapture(await file.arrayBuffer())) });
  } catch (err) {
    if (!(err instanceof CaptureError)) console.error(err);
    postMessage({ error: err instanceof CaptureError ? err.message : 'This file could not be read.' });
  }
};
