// Recognises files by their first bytes. The name and the type in the message can be wrong or a lie.
import { cleanName } from '../names.js';
import { latin1 } from '../parse/stream.js';

const MAGIC = [
  ['image/png', '\x89PNG\r\n\x1a\n'], ['image/jpeg', '\xff\xd8\xff'], ['image/gif', 'GIF8'], ['image/webp', 'WEBP', 8],
  ['application/pdf', '%PDF-'], ['application/postscript', '%!PS'], ['application/zip', 'PK\x03\x04'], ['application/gzip', '\x1f\x8b'],
  ['application/x-7z-compressed', '7z\xbc\xaf\x27\x1c'], ['application/vnd.rar', 'Rar!\x1a\x07'],
  ['program for Windows', 'MZ'], ['program for Linux', '\x7fELF'], ['script', '#!'],
  ['audio/wav', 'WAVE', 8], ['audio/mpeg', 'ID3'], ['video/mp4', 'ftyp', 4], ['font/woff2', 'wOF2'], ['font/woff', 'wOFF'],
];
export const IMAGES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];

export function typeByContent(data) {
  const start = latin1(data.subarray(0, 32));
  return MAGIC.find(([, magic, at = 0]) => start.startsWith(magic, at))?.[0] ?? null;
}

// Office files, apps and many others are ZIP files inside, and that is normal.
const ZIP_INSIDE = /zip|officedocument|opendocument|epub|java-archive|android/i;
const SAME = { 'image/jpg': 'image/jpeg', 'application/x-gzip': 'application/gzip', 'application/x-pdf': 'application/pdf', 'audio/x-wav': 'audio/wav', 'audio/wave': 'audio/wav' };
const VAGUE = /^(application\/octet-stream|binary\/octet-stream|application\/x-download|application\/force-download)?$/;

// Returns a warning if the content is something else than the message says.
export function typeWarning(claimed, data) {
  const real = typeByContent(data);
  const type = (claimed ?? '').split(';')[0].trim().toLowerCase();
  if (VAGUE.test(type)) return null;
  const known = SAME[type] ?? type;
  if (real === known || (real === 'application/zip' && ZIP_INSIDE.test(type))) return null;
  if (real === 'program for Windows' && /msdownload|dosexec|portable-executable|msdos/.test(type)) return null;
  if (real === 'script' && /script|shell|text\/|x-sh|python|perl/.test(type)) return null;
  if (real) return `The message says ${cleanName(type)}, but the content looks like: ${real}.`;
  return IMAGES.includes(known) || known === 'application/pdf' ? `The message says ${cleanName(type)}, but the content does not look like it.` : null;
}

export async function sha256(data) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', data)), b => b.toString(16).padStart(2, '0')).join('');
}

// A name that is safe to save: no folders, no hidden or special characters.
export function fileName(text, fallback = 'file') {
  let name = text ?? '';
  try {
    name = decodeURIComponent(name);
  } catch { /* keep it as it is */ }
  name = (cleanName(name.split(/[\\/]/).at(-1)) ?? '').replace(/[<>:"|?*]/g, '_').replace(/^\.+/, '');
  return name || fallback;
}

export function nameFromHeader(disposition) {
  const match = /filename\*=(?:utf-8'[^']*')?([^;]+)|filename="([^"]+)"|filename=([^;\s]+)/i.exec(disposition ?? '');
  return match ? match[1] ?? match[2] ?? match[3] : null;
}
