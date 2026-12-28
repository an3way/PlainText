// Invented traffic, shown until a real file is opened.

// Devices on the map. pos is [x, z] on the floor of the scene.
const nodes = {
  you: { name: 'Your laptop', ip: '192.168.1.20', pos: [0, 0], kind: 'laptop', about: 'The computer that recorded this traffic. Every line on the map starts or ends here.' },
  router: { name: 'Router', ip: '192.168.1.1', pos: [-2.6, -4.6], kind: 'router', about: 'Answers DNS lookups. DNS is the phone book that turns a site name into an address.' },
  mail: { name: 'mail.example', ip: '192.0.2.25', pos: [2.2, -5], kind: 'server', lock: 'closed', about: 'Uses HTTPS. An observer sees the site name and how much data moved, but not your messages.' },
  cloud: { name: 'cloud.example', ip: '192.0.2.40', pos: [5.9, -2], kind: 'server', lock: 'closed', about: 'Uses HTTPS. File names and contents stay hidden.' },
  video: { name: 'video.example', ip: '192.0.2.90', pos: [5.6, 2.6], kind: 'server', lock: 'closed', about: 'Uses HTTPS. The large, steady flow suggests streaming, even though the content is hidden.' },
  shop: { name: 'shop.example', ip: '203.0.113.80', pos: [-6, -1.2], kind: 'server', bad: true, lock: 'open' },
  news: { name: 'news.example', ip: '198.51.100.14', pos: [-4.6, 3.4], kind: 'server', bad: true, lock: 'open' },
  odd: { name: 'Unknown device', ip: '192.168.1.66', pos: [1.2, 5.2], kind: 'odd', bad: true },
};

// Random numbers with a fixed seed, so the sample is the same on every visit.
let seed = 7;
const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;

// Each packet: time in seconds, sender, receiver, protocol, readable text, finding it belongs to.
const packets = [];
const add = (time, from, to, type, info, finding, dstPort) => packets.push({ time, from, to, type, info, finding, dstPort });

// A question from the laptop and the answer 0.35 s later.
function pair(time, node, question, answer, type, finding) {
  add(time, 'you', node, type, question, finding);
  add(time + 0.35, node, 'you', type, answer, finding);
}

// Normal encrypted traffic
for (const [site, time] of [['mail', 2], ['cloud', 5], ['video', 13]]) {
  const { name, ip } = nodes[site];
  pair(time - 0.9, 'router', `Where is ${name}?`, `${name} is at ${ip}`, 'DNS');
  add(time, 'you', site, 'TLS', `Hello to ${name}, then encryption starts`);
  add(time + 0.4, site, 'you', 'TLS', 'Certificate and keys agreed');
}
for (let t = 3; t < 58; t += 2.6 + random() * 2) pair(t, 'mail', 'Encrypted data', 'Encrypted data', 'TLS');
for (let t = 6; t < 59; t += 1.7 + random() * 1.6) pair(t, 'cloud', 'Encrypted data', 'Encrypted data', 'TLS');
for (let t = 14; t < 59; t += 0.75) add(t + random() * 0.3, 'video', 'you', 'TLS', 'Encrypted data');

// A site without HTTPS
pair(7.4, 'router', 'Where is news.example?', 'news.example is at 198.51.100.14', 'DNS');
['/', '/style.css', '/story/42', '/photo.jpg'].forEach((path, i) =>
  pair(8.4 + i * 0.9, 'news', 'GET ' + path, '200 OK, full page readable', 'HTTP', 'http'));

// A password in plain text
pair(19.2, 'router', 'Where is shop.example?', 'shop.example is at 203.0.113.80', 'DNS');
pair(20.4, 'shop', 'GET /login', '200 OK, login form', 'HTTP', 'pass');
add(23.4, 'you', 'shop', 'HTTP', 'POST /login, email and password readable', 'pass');
add(23.8, 'shop', 'you', 'HTTP', '302 Found, logged in', 'pass');

// A port scan
const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3000, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443];
ports.forEach((port, i) => {
  add(36 + i * 0.12, 'odd', 'you', 'TCP', `Is port ${port} open?`, 'scan', port);
  add(36.08 + i * 0.12, 'you', 'odd', 'TCP', `Port ${port} closed`, 'scan');
});

// Long random-looking DNS names
for (let i = 0; i < 14; i++) {
  const letters = 'abcdefghijkmnpqrstuvwxyz23456789';
  const name = Array.from({ length: 26 }, () => letters[random() * 32 | 0]).join('');
  pair(46 + i * 0.62, 'router', `Where is ${name}.sync.example?`, 'Text record returned', 'DNS', 'dns');
}

packets.sort((a, b) => a.time - b.time);

const sentBy = (finding, from) => packets.filter(p => p.finding === finding && p.from === from);

const findings = {
  pass: {
    kind: 'password', node: 'shop', at: 23.4, color: '#ff5a6a',
    title: 'A password was sent in plain text', short: 'Password in plain text',
    what: 'shop.example has no HTTPS, so the login form crossed the network as normal readable text.',
    why: 'Anyone on the same Wi-Fi could copy it. If you use that password elsewhere, those accounts are at risk too.',
    fix: 'Change the password, and don’t log in to this site until it uses HTTPS.',
    // The secret part stays hidden until the person asks for it.
    proof: ['POST /login HTTP/1.1\nHost: shop.example\n\nemail=sam@mail.example\npassword=', { secret: 'sunflower22' }],
    sure: 'Sure. The password can be read in the recording.',
  },
  scan: {
    kind: 'portscan', node: 'odd', at: 36, color: '#ff8f6b',
    title: 'A device checked your laptop for open ports', short: 'Port scan',
    what: '192.168.1.66 tried 24 different ports in under 3 seconds. All of them were closed.',
    why: 'Scanning is how people look for a way in. It can also be a harmless network tool, so find out whose device it is.',
    fix: 'Check the device list on your router. If nobody recognises it, change the Wi-Fi password.',
    proof: [sentBy('scan', 'odd').slice(0, 5).map(p => `${p.time.toFixed(2)}s  ${p.info}`).join('\n') + '\nand 19 more'],
    sure: 'Sure about the attempts, not about the reason. Normal network tools do the same.',
  },
  dns: {
    kind: 'dns', node: 'router', at: 46, color: '#ffc46b',
    title: 'Unusual DNS lookups, worth checking', short: 'Unusual DNS',
    what: 'Your laptop asked for 14 long, random-looking names under sync.example.',
    why: 'Malware can hide data inside names like these. Some normal apps do it as well, so this is a clue and not proof.',
    fix: 'Find out which program made the requests before you block anything.',
    // Cut "Where is " and "?" so only the name is left.
    proof: [sentBy('dns', 'you').slice(0, 3).map(p => p.info.slice(9, -1)).join('\n')],
    sure: 'Not sure. Content networks and antivirus programs also use names like these.',
  },
  http: {
    kind: 'nohttps', node: 'news', at: 8.4, color: '#c99aff',
    title: 'A site was opened without HTTPS', short: 'No HTTPS',
    what: 'news.example sent its pages unencrypted.',
    why: 'Others on the network can see which pages you read, or change them on the way.',
    fix: 'Turn on HTTPS-only mode in your browser.',
    proof: [sentBy('http', 'you').map(p => p.info).join('\n')],
    sure: 'Sure. The page itself can be read in the recording.',
  },
};

export const sample = { nodes, packets, findings, length: 60, speed: 1 };
