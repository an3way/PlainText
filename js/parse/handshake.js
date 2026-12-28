// The server's side of a TLS handshake: version, cipher and, up to TLS 1.2, the certificate.
import { readCertificate } from './x509.js';

const HANDSHAKE = 22;
const SERVER_HELLO = 2;
const CERTIFICATE = 11;
const SUPPORTED_VERSIONS = 43;
const VERSIONS = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };

const u16 = (data, offset) => data[offset] << 8 | data[offset + 1];
const u24 = (data, offset) => data[offset] << 16 | u16(data, offset + 1);

// Takes the records of a stream apart: { type, version, start, data } with start at the header.
export function* tlsRecords(stream) {
  for (let offset = 0; offset + 5 <= stream.length;) {
    const length = u16(stream, offset + 3);
    if (stream[offset] < 20 || stream[offset] > 23 || stream[offset + 1] !== 3 || offset + 5 + length > stream.length) return;
    yield { type: stream[offset], start: offset, header: stream.subarray(offset, offset + 5), data: stream.subarray(offset + 5, offset + 5 + length) };
    offset += 5 + length;
  }
}

// Handshake messages before the encryption starts, as { type, data } with the 4-byte header.
export function readableMessages(stream) {
  const parts = [];
  for (const { type, data } of tlsRecords(stream)) {
    if (type !== HANDSHAKE) break;
    parts.push(data);
  }
  return splitMessages(concat(parts));
}

export function concat(parts) {
  const joined = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
}

export function splitMessages(data) {
  const messages = [];
  for (let offset = 0; offset + 4 <= data.length;) {
    const end = offset + 4 + u24(data, offset + 1);
    if (end > data.length) break;
    messages.push({ type: data[offset], data: data.subarray(offset, end) });
    offset = end;
  }
  return messages;
}

export function readServerHello(data) {
  if (data.length < 42) return null;
  let version = u16(data, 4);
  let offset = 39 + data[38];
  const cipher = u16(data, offset);
  const random = data.subarray(6, 38);
  for (offset += 5; offset + 4 <= data.length; offset += 4 + u16(data, offset + 2)) {
    if (u16(data, offset) === SUPPORTED_VERSIONS) version = u16(data, offset + 4);
  }
  return { version: VERSIONS[version] ?? 'unknown', cipher, random };
}

// Returns { version, cipher, certificate }, or null without a readable ServerHello.
export function readServerSide(stream) {
  const messages = readableMessages(stream);
  const hello = messages.find(m => m.type === SERVER_HELLO);
  const side = hello && readServerHello(hello.data);
  if (!side) return null;
  const chain = messages.find(m => m.type === CERTIFICATE)?.data;
  // The first certificate of the list belongs to the site itself.
  const size = chain && chain.length >= 10 ? u24(chain, 7) : 0;
  return { ...side, certificate: size && 10 + size <= chain.length ? readCertificate(chain.subarray(10, 10 + size)) : null };
}
