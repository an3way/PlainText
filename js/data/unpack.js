// Unpacks compressed content. A few bytes can unpack to gigabytes, so there is a limit.
import { concat } from '../parse/handshake.js';

export const MAX_UNPACKED = 32 * 1024 * 1024;

async function unpackWith(format, data, max) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream(format)).getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return concat(parts);
    size += value.length;
    if (size > max) {
      reader.cancel().catch(() => {});
      throw new RangeError('too big');
    }
    parts.push(value);
  }
}

// Returns { data, note }. note says what went wrong, and then data stays as it was.
export async function unpack(data, encoding, max = MAX_UNPACKED) {
  const steps = (encoding ?? '').toLowerCase().split(',').map(step => step.trim()).filter(step => step && step !== 'identity').reverse();
  if (steps.length > 3) return { data, note: 'Packed too many times, not opened.' };
  for (const step of steps) {
    const formats = { gzip: ['gzip'], 'x-gzip': ['gzip'], deflate: ['deflate', 'deflate-raw'] }[step];
    if (!formats) return { data, note: `Packed with ${/^[\w-]{1,20}$/.test(step) ? step : 'an unknown method'}, which this site cannot open.` };
    let opened = null;
    for (const format of formats) {
      try {
        opened = await unpackWith(format, data, max);
        break;
      } catch (err) {
        if (err instanceof RangeError) return { data, note: 'Too big when unpacked, so it stays packed.' };
      }
    }
    if (!opened) return { data, note: 'The packed content is damaged or incomplete.' };
    data = opened;
  }
  return { data, note: null };
}
