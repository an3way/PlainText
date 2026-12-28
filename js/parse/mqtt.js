// MQTT: lamps, sensors and switches send short messages under a topic to a server at home.
const TYPES = { 1: 'connect', 3: 'publish', 8: 'subscribe' };
const MAX_MESSAGES = 2000;
const text = data => new TextDecoder().decode(data);

function field(data, at) { // text with its length in front
  const length = data[at] << 8 | data[at + 1];
  return at + 2 + length <= data.length ? { value: data.subarray(at + 2, at + 2 + length), next: at + 2 + length } : null;
}

// Version 5 adds properties: a length and then data that is not needed here.
function skipProperties(data, at) {
  let length = 0;
  for (let i = 0; i < 4; i++) {
    const byte = data[at++];
    length += (byte & 127) * 128 ** i;
    if (!(byte & 128)) break;
  }
  return at + length;
}

function readConnect(data) {
  const protocol = field(data, 0);
  if (!protocol || !/^MQ(TT|Isdp)$/.test(text(protocol.value))) return null;
  const flags = data[protocol.next + 1];
  const version = data[protocol.next];
  let at = protocol.next + 4;
  if (version === 5) at = skipProperties(data, at);
  const read = isThere => {
    const found = isThere ? field(data, at) : null;
    if (found) at = found.next;
    return found && text(found.value);
  };
  const id = read(true);
  if (flags & 4) { // a last message that the server sends if the device disappears
    if (version === 5) at = skipProperties(data, at);
    read(true);
    read(true);
  }
  return { type: 'connect', version, id, user: read(flags & 128), password: read(flags & 64) };
}

// Takes one direction of a connection. Returns the messages with their place in the data.
export function readMqtt(data, version = 4) {
  const messages = [];
  for (let at = 0; at + 2 <= data.length && messages.length < MAX_MESSAGES;) {
    let length = 0;
    let start = at + 1;
    for (let i = 0; i < 4; i++) {
      const byte = data[start++];
      length += (byte & 127) * 128 ** i;
      if (!(byte & 128)) break;
    }
    if (!(start + length <= data.length)) break;
    const type = TYPES[data[at] >> 4];
    const body = data.subarray(start, start + length);
    if (type === 'connect') {
      const connect = readConnect(body);
      if (!connect) break;
      version = connect.version;
      messages.push({ ...connect, start: at });
    } else if (type === 'publish') {
      const topic = field(body, 0);
      if (!topic) break;
      let from = topic.next + (data[at] >> 1 & 3 ? 2 : 0); // a number, if the message has to be confirmed
      if (version === 5) from = skipProperties(body, from);
      messages.push({ type, start: at, topic: text(topic.value), content: body.subarray(from) });
    } else if (type === 'subscribe') {
      const topic = field(body, version === 5 ? skipProperties(body, 2) : 2);
      if (topic) messages.push({ type, start: at, topic: text(topic.value) });
    }
    at = start + length;
  }
  return messages;
}
