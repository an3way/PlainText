// Finds out what devices in the local network call themselves.
// All of this comes from the devices, so a device can also give a false name.
import { joinStream } from './parse/stream.js';

// The most reliable source comes first.
const NAME_SOURCES = ['DHCP', 'mDNS', 'LLMNR', 'NetBIOS', 'UPnP'];
const MODEL_SOURCES = ['mDNS', 'UPnP', 'SSDP'];
const MAX_LENGTH = 63;

// Invisible characters could hide a part of a name or turn its direction around.
export function cleanName(text) {
  const clean = (text ?? '').replace(/\p{C}/gu, '').replace(/\s+/g, ' ').trim().slice(0, MAX_LENGTH);
  return clean || null;
}

const MODEL_TEXT = /^(?:model|md|ty)=(.+)$/i; // Apple devices, speakers and TVs, printers
const CODES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const fromXml = (text, tag) => new RegExp(`<${tag}>([^<]{1,200})</${tag}>`).exec(text)?.[1]
  .replace(/&(amp|lt|gt|quot|apos);/g, (_, code) => CODES[code]);

// Returns a function that describes a device: { name, nameFrom, model, modelFrom }.
export function collectDeviceNames(packets) {
  const known = new Map(); // address or MAC address → { names, models } by source
  const note = (keys, list, source, text) => {
    const clean = cleanName(text);
    if (!clean) return;
    for (const key of keys) {
      if (!key) continue;
      if (!known.has(key)) known.set(key, { names: {}, models: {} });
      known.get(key)[list][source] = clean; // a later message is more up to date
    }
  };

  const hostnames = new Map(); // MAC address → name from DHCP
  const descriptions = new Map(); // connections in which a device sends an XML file
  for (const p of packets) {
    const { dhcp, dns, netbios, ssdp } = p;
    if (dhcp?.fromClient && dhcp.hostname) {
      hostnames.set(dhcp.mac, dhcp.hostname);
      note([dhcp.mac], 'names', 'DHCP', dhcp.hostname);
    }
    // Only this answer makes sure that the device really got the address.
    if (dhcp?.type === 'ack') note([dhcp.address], 'names', 'DHCP', hostnames.get(dhcp.mac));
    if (dns?.response && dns.kind !== 'DNS') {
      for (const { type, name, value } of [...dns.answers, ...dns.additional]) {
        if ((type === 'A' || type === 'AAAA') && value) {
          // A device can also answer for another one, so the name belongs to the address in the record.
          note([value, value === p.src ? p.srcMac : null], 'names', dns.kind, name.replace(/\.local$/i, ''));
        }
        const model = type === 'TXT' && value?.map(text => MODEL_TEXT.exec(text)?.[1]).find(Boolean);
        if (model) note([p.src, p.srcMac], 'models', 'mDNS', model);
      }
    }
    if (netbios) note([netbios.address, netbios.address === p.src ? p.srcMac : null], 'names', 'NetBIOS', netbios.name);
    if (ssdp?.server) note([p.src, p.srcMac], 'models', 'SSDP', ssdp.server);
    if (p.http?.status === 200 && /xml/i.test(p.http.contentType ?? '')) descriptions.set(p.connection, []);
  }

  if (descriptions.size) {
    for (const p of packets) {
      if (p.payload?.length && p.src === p.connection?.server.address) descriptions.get(p.connection)?.push(p);
    }
  }
  for (const sent of descriptions.values()) {
    const text = joinStream(sent).map(piece => piece.text).join('');
    if (!text.includes('<device>')) continue;
    const keys = [sent[0].src, sent[0].srcMac];
    note(keys, 'names', 'UPnP', fromXml(text, 'friendlyName'));
    note(keys, 'models', 'UPnP', fromXml(text, 'modelName'));
  }

  const best = (keys, list, sources) => {
    for (const source of sources) {
      for (const key of keys) {
        const text = known.get(key)?.[list][source];
        if (text) return [text, source];
      }
    }
    return [null, null];
  };
  return (addresses, mac) => {
    const keys = [mac, ...addresses];
    const [name, nameFrom] = best(keys, 'names', NAME_SOURCES);
    const [model, modelFrom] = best(keys, 'models', MODEL_SOURCES);
    return { name, nameFrom, model, modelFrom };
  };
}
