// Phone calls over the internet: SIP arranges the call, RTP carries the voice.
// Without encryption the voice is only coded (G.711), like in old telephones.
import { cleanHost } from '../parse/tls.js';
import { cleanName } from '../names.js';
import { latin1 } from '../parse/stream.js';

const RATE = 8000; // values per second
const MAX_SECONDS = 3600;
const MAX_CALLS = 200;
const SIP = /^(?:([A-Z]{3,10}) (sips?:\S+) SIP\/2\.0|SIP\/2\.0 (\d{3})[^\r\n]*)\r\n/;

const timeOf = p => p.seconds + p.nanos / 1e9;
const party = value => {
  const match = /^\s*(?:"([^"]*)"|([^<]*))?\s*<?sips?:([^>;\s]+)/i.exec(value ?? '');
  if (!match) return null;
  const [user, host] = match[3].includes('@') ? match[3].split('@') : ['', match[3]];
  return cleanName(match[1]) ?? cleanName(match[2]) ?? cleanName(user ? `${user}@${cleanHost(host.split(':')[0]) ?? host}` : host);
};

export function readSip(data) {
  if (data.length < 20 || data[0] < 65) return null;
  const text = latin1(data.subarray(0, 8192));
  const first = SIP.exec(text);
  if (!first) return null;
  const [head, body = ''] = text.split(/\r\n\r\n(.*)/s);
  const header = (name, short) => new RegExp(`^(?:${name}|${short})[ \\t]*:[ \\t]*([^\\r\\n]*)`, 'im').exec(head)?.[1];
  const media = /^m=audio (\d+)(?:\/\d+)? (\S+)/m.exec(body);
  return {
    method: first[1] ?? null, status: Number(first[3]) || null, id: header('call-id', 'i') ?? '', command: /[A-Z]+/.exec(header('cseq', 'cseq') ?? '')?.[0],
    from: party(header('from', 'f')), to: party(header('to', 't')),
    media: media && { address: /^c=IN IP[46] (\S+)/m.exec(body)?.[1], port: Number(media[1]), isEncrypted: /SAVP/.test(media[2]) || /^a=crypto:/m.test(body) },
  };
}

export function readRtp(data) {
  if (data.length < 12 || data[0] >> 6 !== 2) return null;
  let start = 12 + (data[0] & 15) * 4;
  if (data[0] & 16) start += 4 + (data[start + 2] << 8 | data[start + 3]) * 4;
  const end = data.length - (data[0] & 32 ? data[data.length - 1] : 0);
  if (!(start <= end)) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return { type: data[1] & 127, sequence: view.getUint16(2), timestamp: view.getUint32(4), source: view.getUint32(8), data: data.subarray(start, end) };
}

/* ---------- G.711 ---------- */
// Quiet sounds get finer steps than loud ones, so 8 bits are enough for a voice.
export function fromMuLaw(byte) {
  const value = ~byte & 255;
  const size = ((value & 15) * 8 + 132) * 2 ** (value >> 4 & 7) - 132;
  return value & 128 ? -size : size;
}
export function fromALaw(byte) {
  const value = byte ^ 0x55;
  const step = value >> 4 & 7;
  const size = step ? ((value & 15) * 16 + 264) * 2 ** (step - 1) : (value & 15) * 16 + 8;
  return value & 128 ? size : -size;
}
const DECODERS = { 0: fromMuLaw, 8: fromALaw };

/* ---------- calls ---------- */
export function findCalls(packets) {
  const calls = new Map();
  const media = new Map(); // address and port → its call
  for (const p of packets) {
    if (p.protocol !== 'UDP' || !p.payload?.length || p.seconds === null) continue;
    const sip = readSip(p.payload);
    if (sip) {
      if (sip.method === 'INVITE' && !calls.has(sip.id) && calls.size < MAX_CALLS) {
        calls.set(sip.id, { packet: p, from: sip.from, to: sip.to, asked: timeOf(p), answered: null, ended: null, isEncrypted: false, voices: new Map() });
      }
      const call = calls.get(sip.id);
      if (!call) continue;
      if (sip.media) {
        call.isEncrypted ||= sip.media.isEncrypted;
        media.set(`${sip.media.address ?? p.src} ${sip.media.port}`, call);
      }
      if (sip.status >= 200 && sip.status < 300 && sip.command === 'INVITE') call.answered ??= timeOf(p);
      if (sip.method === 'BYE' || sip.method === 'CANCEL') call.ended ??= timeOf(p);
      continue;
    }
    const call = media.get(`${p.dst} ${p.dstPort}`) ?? media.get(`${p.src} ${p.srcPort}`);
    const rtp = call && readRtp(p.payload);
    if (!rtp || (rtp.type >= 72 && rtp.type <= 76)) continue; // these are reports about the quality
    const key = `${p.src} ${p.srcPort}`;
    if (!call.voices.has(key)) call.voices.set(key, []);
    call.voices.get(key).push({ time: timeOf(p), ...rtp });
  }
  return [...calls.values()].map(({ voices, ...call }) => {
    const all = [...voices.values()];
    const end = call.ended ?? all.flat().reduce((max, part) => Math.max(max, part.time), 0);
    return {
      ...call, voices: all, duration: call.answered === null ? null : Math.max(0, end - call.answered),
      canPlay: !call.isEncrypted && all.some(voice => voice.some(part => DECODERS[part.type])),
    };
  });
}

// Puts the voices of a call into a WAV file, one on the left and one on the right.
export function callToWav({ voices }) {
  const playable = voices.map(voice => voice.filter(part => DECODERS[part.type])).filter(voice => voice.length).slice(0, 2);
  if (!playable.length) return null;
  const start = Math.min(...playable.map(voice => voice[0].time));
  const sides = playable.map(voice => {
    // The timestamps count the values, so gaps stay silent and mixed up packets find their place.
    const first = voice[0];
    const lead = Math.round((first.time - start) * RATE);
    return voice.map(part => ({ at: lead + ((part.timestamp - first.timestamp) | 0), decode: DECODERS[part.type], data: part.data }))
      .filter(({ at, data }) => at >= 0 && at + data.length <= MAX_SECONDS * RATE);
  });
  const length = sides.flat().reduce((max, { at, data }) => Math.max(max, at + data.length), 0);
  const channels = sides.length;
  const wav = new Uint8Array(44 + length * channels * 2);
  const view = new DataView(wav.buffer);
  const write = (at, text) => wav.set(new TextEncoder().encode(text), at);
  write(0, 'RIFF');
  view.setUint32(4, wav.length - 8, true);
  write(8, 'WAVEfmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // plain numbers, not compressed
  view.setUint16(22, channels, true);
  view.setUint32(24, RATE, true);
  view.setUint32(28, RATE * channels * 2, true);
  view.setUint16(32, channels * 2, true);
  view.setUint16(34, 16, true);
  write(36, 'data');
  view.setUint32(40, wav.length - 44, true);
  sides.forEach((parts, side) => {
    for (const { at, decode, data } of parts) data.forEach((byte, i) => view.setInt16(44 + ((at + i) * channels + side) * 2, decode(byte), true));
  });
  return wav;
}
