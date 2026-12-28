// Finds passwords that crossed the network without encryption:
// HTTP forms, HTTP Basic, FTP (and POP3, which uses the same commands), Telnet and MQTT.
import { readMqtt } from '../parse/mqtt.js';
import { joinBytes, joinStream, latin1 } from '../parse/stream.js';

const MAX_BODY = 64 * 1024;
const MAX_SHOWN = 5;

/* ---------- HTTP ---------- */
const REQUEST = /(GET|POST|PUT|PATCH) (\S{1,8000}) HTTP\/1\.[01]\r\n/g;

// "userPassword", "user_password" and "user[password]" all count. "passenger" does not.
export function isPasswordField(name) {
  const words = name.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase();
  return /(^|[^a-z])(pass|password|passwd|passwort|passphrase|passcode|pwd|psw)([^a-z]|$)/.test(words);
}
const isUserField = name => /user|login|e-?mail|account/i.test(name);

// Switches such as "show_password=1" are not passwords.
const isRealValue = value => value !== '' && !/^(true|false|on|off|yes|no|null|0|1)$/i.test(value);

function jsonFields(text) {
  try {
    const data = JSON.parse(new TextDecoder().decode(Uint8Array.from(text, c => c.charCodeAt(0))));
    const inner = data && typeof data === 'object' ? Object.entries(data) : [];
    return inner
      .flatMap(([key, value]) => value && typeof value === 'object' ? Object.entries(value) : [[key, value]])
      .filter(([, value]) => typeof value === 'string');
  } catch {
    return []; // cut off or not JSON
  }
}

export function bodyFields(headers, body) {
  if (/\r\ncontent-type:[^\r]*json/i.test(headers)) return jsonFields(body);
  if (/\r\ncontent-type:[^\r]*multipart\/form-data/i.test(headers)) {
    return [...body.matchAll(/name="([^"\r\n]{1,200})"\r\n\r\n([^\r\n]{0,1000})\r\n/g)].map(m => [m[1], m[2]]);
  }
  if (/\r\ncontent-type:[^\r]*x-www-form-urlencoded/i.test(headers)) return [...new URLSearchParams(body)];
  return [];
}

function readBasic(headers) {
  const match = /\r\nauthorization:[ \t]*basic[ \t]+([a-z0-9+/=]+)/i.exec(headers);
  if (!match) return null;
  try {
    const text = atob(match[1]);
    const colon = text.indexOf(':');
    return colon < 0 || colon === text.length - 1 ? null : { user: text.slice(0, colon), secret: text.slice(colon + 1) };
  } catch {
    return null;
  }
}

function* httpPasswords(packets) {
  for (const { text, packetAt } of joinStream(packets)) {
    REQUEST.lastIndex = 0;
    for (let match; (match = REQUEST.exec(text));) {
      const [, method, target] = match;
      const headersEnd = text.indexOf('\r\n\r\n', match.index);
      if (headersEnd < 0) break;
      const headers = text.slice(match.index, headersEnd);
      const length = Math.min(MAX_BODY, Number(/\r\ncontent-length:[ \t]*(\d+)/i.exec(headers)?.[1] ?? 0));
      const bodyStart = headersEnd + 4;
      const body = text.slice(bodyStart, bodyStart + length);
      REQUEST.lastIndex = bodyStart + length;

      const [path, query = ''] = target.split('?');
      const line = `${method} ${path.slice(0, 80)}`;
      const basic = readBasic(headers);
      if (basic) yield { ...basic, way: 'HTTP Basic', line, sure: true, packet: packetAt(match.index) };

      const fields = [...new URLSearchParams(query), ...bodyFields(headers, body)];
      const field = fields.find(([name, value]) => isPasswordField(name) && isRealValue(value));
      if (field) {
        yield {
          way: 'HTTP form', line, field: field[0], secret: field[1],
          user: fields.find(([name, value]) => isUserField(name) && !isPasswordField(name) && value)?.[1],
          // The password sits in the body, which may have come in a later packet.
          packet: packetAt(body ? bodyStart : match.index),
        };
      }
    }
  }
}

/* ---------- FTP and POP3 ---------- */
function* commandPasswords(packets, port) {
  for (const { text, packetAt } of joinStream(packets)) {
    let user = null;
    for (const match of text.matchAll(/^(USER|PASS) ([^\r\n]{1,200})\r?$/gim)) {
      if (match[1].toUpperCase() === 'USER') user = match[2];
      // Anonymous FTP asks for any text as password, so there is no secret in it.
      else if (user !== null && !/^(anonymous|ftp)$/i.test(user)) {
        yield { way: port === 110 ? 'POP3' : 'FTP', user, secret: match[2], sure: true, packet: packetAt(match.index) };
      }
    }
  }
}

/* ---------- MQTT ---------- */
function* mqttPasswords(packets) {
  const { data, packetAt } = joinBytes(packets, MAX_BODY);
  for (const { type, user, password, start } of readMqtt(data)) {
    if (type === 'connect' && password) yield { way: 'MQTT (smart home)', user, secret: password, sure: true, packet: packetAt(start) };
  }
}

/* ---------- Telnet ---------- */
// Telnet mixes control codes into the text. They start with byte 255.
function withoutControlCodes(data) {
  const out = [];
  for (let i = 0; i < data.length; i++) {
    if (data[i] !== 255) out.push(data[i]);
    else if (data[i + 1] === 250) { // a longer option, ends with 255 240
      while (i < data.length && !(data[i] === 255 && data[i + 1] === 240)) i++;
      i++;
    } else i += data[i + 1] >= 251 ? 2 : 1;
  }
  return latin1(Uint8Array.from(out));
}

// The server asks "Password:" and then the person types, often one letter per packet.
function* telnetPasswords(packets, isFromClient) {
  let prompt = '';
  let reading = null;
  let typed = '';
  let user;
  let firstKey = null;
  let nextSeq = null;
  for (const p of packets) {
    const text = withoutControlCodes(p.payload);
    if (!isFromClient(p)) {
      prompt = (prompt + text).slice(-80);
      if (/password: *$/i.test(prompt)) reading = 'password';
      else if (/(login|username): *$/i.test(prompt)) reading = 'user';
      else continue;
      typed = '';
      firstKey = null;
      prompt = '';
      continue;
    }
    if (p.payload.length === 0 || (nextSeq !== null && ((p.seq - nextSeq) | 0) < 0)) continue; // sent again
    nextSeq = (p.seq + p.payload.length) >>> 0;
    if (!reading) continue;
    for (const char of text) {
      if (char === '\r' || char === '\n') {
        if (reading === 'user') user = typed;
        else if (typed) yield { way: 'Telnet', user, secret: typed, sure: true, packet: firstKey };
        reading = null;
        break;
      }
      firstKey ??= p;
      if (char === '\b' || char === '\x7f') typed = typed.slice(0, -1);
      else if (char >= ' ' && typed.length < 200) typed += char;
    }
  }
}

/* ---------- findings ---------- */
const FILTERS = { FTP: 'ftp.request.command == "PASS"', POP3: 'pop.request.command == "PASS"', Telnet: 'telnet.data', 'MQTT (smart home)': 'mqtt.msgtype == 1' };

export function findPasswords({ packets, connections }) {
  const packetsOf = new Map(connections.filter(c => c.protocol === 'TCP' && !c.tls).map(c => [c, []]));
  for (const p of packets) if (p.payload?.length) packetsOf.get(p.connection)?.push(p);

  const byServer = new Map();
  for (const [c, all] of packetsOf) {
    // Data inside one computer never crossed a network.
    if (c.client.address === c.server.address) continue;
    const isFromClient = p => p.src === c.client.address && p.srcPort === c.client.port;
    const sent = all.filter(isFromClient);
    const found = c.server.port === 23 ? telnetPasswords(all, isFromClient)
      : c.http ? httpPasswords(sent)
      : c.server.port === 1883 ? mqttPasswords(sent)
      : commandPasswords(sent, c.server.port);
    const place = c.host ?? c.server.address;
    for (const login of found) {
      if (!byServer.has(place)) byServer.set(place, new Map());
      // The browser sends the same Basic password with every request. Once is enough.
      const logins = byServer.get(place);
      const key = JSON.stringify([login.way, login.user, login.secret]);
      if (logins.has(key)) logins.get(key).packets.push(login.packet);
      else logins.set(key, { ...login, packets: [login.packet] });
    }
  }

  return [...byServer].map(([place, map]) => {
    const logins = [...map.values()];
    const proof = [];
    for (const [i, { way, line, field, user, secret }] of logins.slice(0, MAX_SHOWN).entries()) {
      if (i) proof.push('\n\n');
      proof.push(`${way}${line ? `, ${line}` : ''}\n${user ? `user: ${user}\n` : ''}${field ?? 'password'}: `, { secret });
    }
    if (logins.length > MAX_SHOWN) proof.push(`\n\nand ${logins.length - MAX_SHOWN} more`);
    return {
      kind: 'password', filter: [...new Set(logins.map(l => FILTERS[l.way] ?? 'tcp.len > 0'))].join(' || '),
      title: logins.length === 1 ? 'A password was sent in plain text' : `${logins.length} passwords were sent in plain text`,
      short: 'Password in plain text',
      proof,
      what: `A login to ${place} crossed the network without encryption, as normal readable text.`,
      why: 'Anyone on the same network could copy it. If the password is used elsewhere, those accounts are at risk too.',
      fix: 'Change the password, and don’t log in there again until the connection is encrypted.',
      sure: logins.some(l => l.sure)
        ? 'Sure. The login method itself marks this text as a password.'
        : 'Quite sure. We recognise the field by its name, so it could hold something else.',
      signs: { user: logins.some(l => l.user), certain: logins.some(l => l.sure) }, // for the story
      packets: logins.flatMap(l => l.packets),
    };
  });
}
