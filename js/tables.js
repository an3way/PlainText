// The big sheet over the map: packets, transferred data, conversations, protocols, devices and comparison.
import { readFilter } from './analyst/filter.js';
import { countProtocols } from './analyst/talks.js';
import { decode } from './data/decode.js';
import { formatBytes, plural } from './format.js';
import { $, el, formatTime, saveFile, state, withSecrets } from './state.js';
import { LIST_DATE } from './trackers.js';

const TABS = { packets: 'Packets', data: 'Data', talks: 'Conversations', protocols: 'Protocols', network: 'Your network', compare: 'Comparison' };
const HEADS = {
  packets: [['Time', 'time'], ['Route', 'route'], ['Type', 'type'], ['What anyone could see']],
  data: [['Time', 'time'], ['Route', 'route'], ['What'], ['Size', 'size'], ['Encryption', 'lock']],
  talks: [['Time', 'time'], ['Route', 'route'], ['Port', 'lock'], ['Packets', 'size'], ['Sent', 'size'], ['Received', 'size'], ['Length', 'size'], ['Encryption', 'lock']],
};
// Tens of thousands of table rows would freeze the page, so they are added while scrolling.
const ROWS_AT_ONCE = 300;

let tab = 'packets';
let matches = [];
let drawn = 0;
let only = null; // numbers of the packets of one event, null for all packets
let areNamesHidden = false;
let openPacket = () => {};
let urls = []; // pictures and sounds that are shown at the moment

/* ---------- lists ---------- */
function collect() {
  const { nodes, packets, data, talks } = state.data;
  if (tab === 'data') return data.map((entry, index) => ({ index, entry, from: entry.from, to: entry.to, type: entry.encryption, info: entry.what }));
  if (tab === 'talks') {
    return talks.map((entry, index) => ({ index, entry, from: entry.client, to: entry.server, type: entry.protocol, info: entry.encryption, protocol: entry.protocol, dstPort: entry.port }));
  }
  return packets.map((entry, index) => ({
    ...entry, index, entry,
    // In a group such as "5 others" the packet still knows its real name.
    from: entry.fromName ?? nodes[entry.from].name, to: entry.toName ?? nodes[entry.to].name,
  }));
}

const cells = {
  packets: ({ entry: p, from, to }) => [p.time.toFixed(2), `${from} → ${to}`, p.type, p.info],
  data: ({ entry: d }) => [d.time.toFixed(2), `${d.from} → ${d.to}`, d.what, formatBytes(d.size), d.encryption],
  talks: ({ entry: t }) => [t.time.toFixed(2), `${t.client} → ${t.server}`, `${t.protocol} ${t.port}`, t.packets.toLocaleString('en'), formatBytes(t.up), formatBytes(t.down), `${t.duration.toFixed(1)} s`, t.encryption],
};

function drawList() {
  const fits = readFilter($('find').value);
  matches = collect().filter(row => (tab !== 'packets' || !only || only.has(row.index)) && fits(row));
  drawn = 0;
  $('count').textContent = plural(matches.length, { packets: 'packet', data: 'entry', talks: 'conversation' }[tab]).replace('entrys', 'entries');
  $('every').hidden = !(only && tab === 'packets');
  $('head-row').replaceChildren(...HEADS[tab].map(([text, column]) => el('th', { text, className: column ? `col-${column}` : '' })));
  $('body').replaceChildren();
  $('rows').scrollTop = 0;
  drawMoreRows();
}

function drawMoreRows() {
  const next = matches.slice(drawn, drawn + ROWS_AT_ONCE);
  drawn += next.length;
  $('body').append(...next.map(row => {
    const [first, ...rest] = cells[tab](row);
    const opens = tab !== 'packets';
    const start = opens ? el('td', {}, el('button', { text: first, ariaExpanded: 'false' })) : el('td', { text: first });
    return el('tr', { className: row.entry.finding || row.entry.files?.some(f => f.warning) ? 'bad' : '', data: { index: row.index } }, start, ...rest.map(text => el('td', { text })));
  }));
}

/* ---------- details of one row ---------- */
const canFollow = encryption => encryption === 'None' || encryption.startsWith('Decrypted');
const pairs = list => el('dl', {}, ...list.flatMap(([name, value]) => [el('dt', { text: name }), el('dd', {}, ...withSecrets([value]))]));

function showBlob(data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  urls.push(url);
  return url;
}

// Runs a job of the worker behind a button and shows an error next to it.
function jobButton(text, run) {
  const button = el('button', { className: 'link', text });
  button.onclick = async () => {
    button.disabled = true;
    try {
      await run(button);
    } catch (err) {
      button.after(el('span', { text: ` ${err.message}` }));
    }
    button.disabled = false;
  };
  return button;
}

function fileBox(file) {
  const { engine } = state.data;
  const get = () => engine.ask('file', { id: file.id });
  return el('div', { className: 'file' },
    el('b', { text: file.name }), el('p', { text: `${file.source} file, ${file.type}, ${formatBytes(file.size)}` }),
    file.warning && el('p', { className: 'warning', text: file.warning }),
    el('p', { className: 'hash', text: `SHA-256 ${file.sha256}` }),
    jobButton('Save', async () => saveFile(await get(), file.name)),
    // Only formats that are pictures by content. HTML and SVG could run scripts, so they stay text.
    file.isImage && jobButton('Show picture', async button => {
      button.replaceWith(el('img', { src: showBlob(await get(), file.type), alt: `Picture from the recording: ${file.name}` }));
    }));
}

function dataDetails(d) {
  const { engine } = state.data;
  return [
    el('p', { text: `${formatBytes(d.size)}. Encryption: ${d.encryption}.` }),
    d.note && el('p', { text: d.note }),
    d.up !== undefined && el('p', { text: `Sent ${formatBytes(d.up)}, received ${formatBytes(d.down)}.` }),
    d.fields.length > 0 && el('h3', { text: d.isRequest ? 'Sent fields' : 'Fields' }), d.fields.length > 0 && pairs(d.fields),
    ...d.files.map(fileBox),
    d.sound !== null && d.sound !== undefined && jobButton('Listen to the call', async button => {
      button.replaceWith(el('audio', { controls: true, src: showBlob(await engine.ask('sound', { id: d.sound }), 'audio/wav') }));
    }),
    d.text?.length > 0 && el('h3', { text: 'Text' }), d.text?.length > 0 && el('pre', {}, ...withSecrets(d.text)),
    d.headers.length > 0 && el('details', {}, el('summary', { text: `${d.headers.length} headers` }), pairs(d.headers)),
    canFollow(d.encryption) && d.connection >= 0 && jobButton('Follow stream', () => follow(d.connection)),
  ];
}

const talkDetails = t => [
  canFollow(t.encryption) && t.hasContent ? jobButton('Follow stream', () => follow(t.id))
    : el('p', { text: t.hasContent ? 'Encrypted. Can’t be read without the keys.' : 'No content was sent.' }),
];

function toggleDetails(row) {
  const button = row.querySelector('button');
  const isOpen = button.ariaExpanded === 'true';
  button.ariaExpanded = String(!isOpen);
  if (isOpen) return row.nextSibling.remove();
  const entry = state.data[tab][row.dataset.index];
  row.after(el('tr', { className: 'details' }, el('td', { colSpan: tab === 'data' && matchMedia('(max-width:820px)').matches ? 3 : HEADS[tab].length }, ...(tab === 'data' ? dataDetails : talkDetails)(entry))));
}

/* ---------- follow stream ---------- */
async function follow(id) {
  const { talk, isCut } = await state.data.engine.ask('follow', { id });
  showPage(
    el('button', { className: 'back', text: `← ${TABS[tab]}`, onclick: draw }),
    el('h2', { text: 'The whole conversation' }),
    el('p', { className: 'lead', text: 'In the order in which it was sent. Dots stand for bytes that are no text, hidden parts for passwords and tokens.' }),
    ...talk.map(({ fromClient, time, from, to, parts }) => el('div', { className: fromClient ? 'said' : 'said answer' },
      el('p', { text: `${formatTime(time)}  ${from} → ${to}` }), el('pre', {}, ...withSecrets(parts)))),
    talk.length === 0 && el('p', { text: 'Nothing readable was sent.' }),
    isCut && el('p', { text: 'The rest is left out, because it is very long.' }),
  );
}

/* ---------- pages ---------- */
function showPage(...content) {
  $('bar').hidden = true;
  $('table').hidden = true;
  $('page').hidden = false;
  $('page').replaceChildren(...content.filter(Boolean));
  $('rows').scrollTop = 0;
}

function bar(share) {
  const line = el('span', { className: 'share' }, el('i'));
  line.firstChild.style.width = `${Math.max(1, share * 100)}%`;
  return line;
}

const protocolsPage = () => [
  el('h2', { text: 'Protocols' }),
  el('p', { className: 'lead', text: 'Every packet counts once, for the highest protocol that we recognise.' }),
  el('table', {}, el('thead', {}, el('tr', {}, ...['Protocol', 'Share', '', 'Size', 'Packets'].map(text => el('th', { text })))),
    el('tbody', {}, ...countProtocols(state.data.packets).map(p => el('tr', {},
      el('td', { text: p.name }), el('td', { text: `${(p.share * 100).toFixed(1)}%` }), el('td', {}, bar(p.share)), el('td', { text: formatBytes(p.bytes) }), el('td', { text: p.packets.toLocaleString('en') }))))),
];

function networkPage() {
  const { profiles, advice, packets } = state.data;
  if (!profiles.length) return [el('h2', { text: 'No devices to describe' }), el('p', { className: 'lead', text: 'This recording has no traffic that we can assign to a device.' })];
  const sites = new Map();
  const hide = (name, kind, map) => {
    if (!areNamesHidden) return name;
    if (!map.has(name)) map.set(name, `${kind} ${map.size + 1}`);
    return map.get(name);
  };
  const end = packets.at(-1)?.time ?? 0;
  return [
    el('h2', { text: 'What your network tells about you' }),
    el('p', { className: 'lead', text: 'Nobody had to read a message for this. Most devices talk all the time, also when nobody uses them.' }),
    el('button', { className: 'link', text: areNamesHidden ? 'Show names and addresses' : 'Hide names and addresses', onclick: () => { areNamesHidden = !areNamesHidden; draw(); } }),
    ...profiles.map((p, i) => {
      const highest = Math.max(...p.activity, 1);
      const strip = el('div', { className: 'activity', role: 'img', ariaLabel: `Activity from 0:00 to ${formatTime(end)}` }, ...p.activity.map(size => {
        const piece = el('i');
        piece.style.height = `${size ? Math.max(8, Math.sqrt(size / highest) * 100) : 0}%`;
        return piece;
      }));
      return el('article', { className: 'device' },
        el('h3', { text: areNamesHidden ? `Device ${i + 1}` : p.name }),
        el('p', { text: `${i === 0 && profiles.length > 1 ? 'The most talkative device. ' : ''}${formatBytes(p.bytes)} sent and received${p.maker && !areNamesHidden ? `. Network card: ${p.maker}` : ''}.` }),
        strip, el('p', { className: 'ends' }, el('span', { text: '0:00' }), el('span', { text: 'When it was active' }), el('span', { text: formatTime(end) })),
        el('ul', {},
          p.system && el('li', { text: `${p.system.text} (${p.system.sure})` }),
          ...p.programs.map(program => el('li', { text: `Program: ${program.text}. ${program.basis} (${program.sure})` })),
          p.siteCount > 0 && el('li', { text: `Talked to ${plural(p.siteCount, 'site')}, most with ${p.sites.map(site => `${hide(site.name, 'Site', sites)} (${formatBytes(site.bytes)})`).join(', ')}` }),
          ...p.trackers.map(t => el('li', { text: `Advertising or tracking: ${t.company}, ${t.country}. ${t.connections ? plural(t.connections, 'connection') : `${plural(t.lookups, 'name lookup')}`}` }))));
    }),
    el('h3', { text: 'Three things you can do' }), el('ol', {}, ...advice.map(text => el('li', { text }))),
    el('p', { className: 'lead', text: `Our own short list of advertising companies, ${LIST_DATE}. It is not complete. The country is where the company sits, the server can be somewhere else.` }),
  ];
}

function comparePage() {
  const c = state.data.compare;
  const device = d => `${d.name ?? d.address}${d.maker ? `, ${d.maker}` : ''}${d.mac ? `, ${d.mac}` : ''}${d.isRandom ? '. Random address, so it can also be a known phone' : ''}`;
  const part = (title, list, text = entry => entry) => [
    el('h3', { text: `${title}: ${list.length}` }),
    list.length > 0 && el('ul', {}, ...list.slice(0, 50).map(entry => el('li', { text: text(entry) }))),
    list.length > 50 && el('p', { text: `and ${list.length - 50} more` }),
  ];
  return [
    el('h2', { text: 'What changed' }),
    el('p', { className: 'lead', text: `Before: ${c.name}. Now: ${state.data.file.name}. New does not mean dangerous, it only shows where to look.` }),
    ...part('New devices', c.newDevices, device), ...part('Devices that are gone', c.goneDevices, device),
    ...part('New open ports in your network', c.newPorts), ...part('New sites', c.newSites), ...part('New addresses without a name', c.newAddresses), ...part('Sites that are gone', c.goneSites),
    el('h3', { text: 'Amount of data' }),
    el('p', { text: `${formatBytes(c.bytesBefore)} before, ${formatBytes(c.bytesNow)} now. Per second: ${formatBytes(Math.round(c.speedBefore))} before, ${formatBytes(Math.round(c.speedNow))} now.` }),
  ];
}

// Encoded text can be pasted here, for example a cookie from the list.
function decoder() {
  const input = el('input', { type: 'text', placeholder: 'Paste Base64, hex, URL or JWT', ariaLabel: 'Text to decode' });
  const output = el('div', { ariaLive: 'polite' });
  input.oninput = () => {
    const found = decode(input.value);
    output.replaceChildren(...found.flatMap(({ kind, text, note }) => [el('h3', { text: kind }), el('pre', { text }), note && el('p', { text: note })].filter(Boolean)),
      ...input.value.trim() && !found.length ? [el('p', { text: 'This fits none of the formats.' })] : []);
  };
  return el('details', { id: 'decoder' }, el('summary', { text: 'Decoder' }), el('p', { text: 'This is encoding and not encryption: everybody can undo it without a key.' }), input, output);
}

/* ---------- the sheet ---------- */
function draw() {
  for (const url of urls) URL.revokeObjectURL(url);
  urls = [];
  const { file, compare } = state.data;
  $('tabs').hidden = !file;
  $('tabs').replaceChildren(...Object.entries(TABS).filter(([key]) => key !== 'compare' || compare)
    .map(([key, text]) => el('button', { text, data: { tab: key }, ariaPressed: String(key === tab) })));
  $('tabs').querySelector('[aria-pressed=true]').scrollIntoView({ block: 'nearest', inline: 'center' });
  $('app').classList.toggle('private', areNamesHidden && tab === 'network' && !$('sheet').hidden);
  const page = { protocols: protocolsPage, network: networkPage, compare: comparePage }[tab];
  if (page) return showPage(...page());
  $('bar').hidden = false;
  $('table').hidden = false;
  $('table').dataset.kind = tab;
  $('page').hidden = tab !== 'data';
  $('page').replaceChildren(...tab === 'data' ? [decoder()] : []);
  drawList();
}

export function showSheet(on, { numbers = null, view = 'packets' } = {}) {
  only = numbers && new Set(numbers);
  tab = view;
  $('sheet').hidden = !on;
  $('all').querySelector('.long').textContent = on ? 'Back to the map' : 'Show every packet';
  $('all').querySelector('.short').textContent = on ? 'Map' : 'Packets';
  $('all').setAttribute('aria-expanded', on);
  if (on) draw();
  else $('app').classList.remove('private');
}

export function startTables(onPacket) {
  openPacket = onPacket;
  $('find').oninput = drawList;
  $('rows').onscroll = () => {
    const { scrollTop, clientHeight, scrollHeight } = $('rows');
    if (!$('table').hidden && drawn < matches.length && scrollTop + clientHeight > scrollHeight - 600) drawMoreRows();
  };
  $('every').onclick = () => { only = null; drawList(); };
  $('all').onclick = () => showSheet($('sheet').hidden);
  $('tabs').onclick = e => {
    const { tab: key } = e.target.dataset;
    if (!key) return;
    [tab, only] = [key, null];
    $('find').value = '';
    draw();
    const button = $('tabs').querySelector(`[data-tab="${key}"]`);
    button.focus();
    button.scrollIntoView({ block: 'nearest', inline: 'center' });
  };
  $('body').onclick = e => {
    const row = e.target.closest('tr[data-index]');
    if (!row) return;
    if (tab === 'packets') openPacket(state.data.packets[row.dataset.index]);
    else toggleDetails(row);
  };
}

