// Printers on port 9100 take a document as it is, without any encryption.
// Around it there can be printer commands (PJL).
import { latin1 } from '../parse/stream.js';

const END_OF_JOB = '\x1b%-12345X';
const MAX_JOBS = 100;

// Returns the documents as { start, data }.
export function printedDocuments(data) {
  const text = latin1(data);
  const documents = [];
  for (let at = 0; at < data.length && documents.length < MAX_JOBS;) {
    const found = [text.indexOf('%PDF-', at), text.indexOf('%!PS', at)].filter(i => i >= 0);
    if (!found.length) break;
    const start = Math.min(...found);
    const end = text.indexOf(END_OF_JOB, start);
    documents.push({ start, data: data.subarray(start, end < 0 ? data.length : end) });
    at = end < 0 ? data.length : end;
  }
  // Other formats are only for the printer, but they can still be saved.
  return documents.length || !data.length ? documents : [{ start: 0, data }];
}
