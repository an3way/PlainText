// Decodes Base64, hex, URL encoding and JWT. This is encoding and not encryption:
// everybody can undo it, no key is needed.
const MAX_INPUT = 100000;

const asText = data => {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(data);
    return /[\u0000-\u0008\u000e-\u001f]/.test(text) ? null : text;
  } catch {
    return null;
  }
};

function fromBase64(text) {
  const clean = text.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (clean.length < 4 || clean.length % 4 === 1 || !/^[A-Za-z0-9+/]+$/.test(clean)) return null;
  return asText(Uint8Array.from(atob(clean), c => c.charCodeAt(0)));
}

// Returns [{ kind, text, note }], one entry for every encoding that fits.
export function decode(input) {
  const text = input.trim();
  if (!text || text.length > MAX_INPUT) return [];
  const results = [];

  const parts = text.replace(/^Bearer\s+/i, '').split('.');
  if (parts.length === 3 && parts.every(part => /^[\w-]*$/.test(part))) {
    const opened = parts.slice(0, 2).map(fromBase64);
    try {
      const [head, content] = opened.map(part => JSON.stringify(JSON.parse(part), null, 2));
      if (head.startsWith('{')) results.push({ kind: 'JWT', text: `${head}\n${content}`, note: 'Everybody can read it. The last part is a signature, it only protects against changes and was not checked.' });
    } catch { /* not a JWT */ }
  }
  const hex = text.replace(/^0x|[\s:]/g, '');
  if (hex.length >= 4 && hex.length % 2 === 0 && /^[0-9a-f]+$/i.test(hex)) {
    const opened = asText(Uint8Array.from(hex.match(/../g), pair => parseInt(pair, 16)));
    if (opened) results.push({ kind: 'Hex', text: opened, note: null });
  }
  if (/%[0-9a-f]{2}/i.test(text)) {
    try {
      results.push({ kind: 'URL', text: decodeURIComponent(text.replace(/\+/g, ' ')), note: null });
    } catch { /* damaged */ }
  }
  const base64 = fromBase64(text.replace(/^Basic\s+/i, ''));
  if (base64) results.push({ kind: 'Base64', text: base64, note: null });
  return results;
}
