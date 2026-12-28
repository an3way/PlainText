// Panels, timeline and packet list.
import { formatBytes, plural } from './format.js';
import { sample } from './sample.js';

const $ = id => document.getElementById(id);

export const reducedMotion = matchMedia('(prefers-reduced-motion:reduce)').matches;

// What the person is looking at. scene.js reads this on every frame.
export const state = {
  data: sample, // nodes, packets, findings, length in seconds, playback speed
  time: reducedMotion ? 23.8 : 0,
  playing: !reducedMotion,
  selected: null, // key of a finding or a node, null for the overview
  packet: null, // the packet chosen in the list
  view: 'findings', // what the panel shows: 'findings' or 'story'
  event: null, // number of the chosen event in the story
};

let passwordShown = false;
let selectionChanged = () => {};
export const onSelectionChange = fn => { selectionChanged = fn; };
let dataChanged = () => {};
export const onDataChange = fn => { dataChanged = fn; };

// Creates an element. Text goes through textContent, so packet data can never become HTML.
function el(tag, { text, className, data, ...props } = {}, ...children) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  Object.assign(node.dataset, data);
  Object.assign(node, props);
  node.append(...children);
  return node;
}

function formatTime(seconds) {
  const whole = Math.max(0, Math.floor(Math.min(seconds, state.data.length - 0.01)));
  const two = n => String(n).padStart(2, '0');
  const hours = Math.floor(whole / 3600);
  const minutes = Math.floor(whole / 60) % 60;
  return (hours ? `${hours}:${two(minutes)}` : minutes) + ':' + two(whole % 60);
}

/* ---------- findings panel ---------- */
const backButton = () =>
  el('button', { className: 'back', text: state.view === 'story' ? '← Story' : '← All findings', data: { go: '' } });

// A list of buttons: a coloured dot, a name and a short value.
const buttonList = entries => el('div', { className: 'list' }, ...entries.map(({ key, color, name, value }) => {
  const button = el('button', { data: { go: key } }, el('i'), el('b', { text: name }), el('span', { text: value }));
  button.style.setProperty('--c', color);
  return button;
}));

const findingList = findings => buttonList(Object.entries(findings).map(([key, f]) =>
  ({ key, color: f.color, name: f.short, value: formatTime(f.at) })));

const sampleOverview = ({ packets, findings }) => [
  el('h2', { text: 'Four things to look at' }),
  el('p', { className: 'lead', text: `${packets.length} packets in one minute. Most were encrypted or routine.` }),
  findingList(findings),
];

function fileOverview({ nodes, findings, file }) {
  const count = Object.keys(findings).length;
  const devices = Object.entries(nodes).filter(([key]) => key !== 'you');
  return [
    el('h2', { text: count === 0 ? 'Nothing suspicious found' : count === 1 ? 'One thing to look at' : `${count} things to look at` }),
    ...file.facts.map(text => el('p', { className: 'lead', text })),
    count ? findingList(findings) : el('p', {
      className: 'about',
      text: 'We looked for readable passwords, pages without HTTPS, port scans and unusual DNS lookups. Other problems are possible, so this does not prove that everything is safe.',
    }),
    el('h3', { text: 'On the map' }),
    buttonList(devices.map(([key, node]) => ({ key, color: node.bad ? '#ff4a5c' : '#5c9bff', name: node.name, value: formatBytes(node.bytes) }))),
  ];
}

const overview = () => state.data.file ? fileOverview(state.data) : sampleOverview(state.data);

/* ---------- story ---------- */
// The invented sample has no story, because there are no real packets behind it.
const viewSwitch = () => el('div', { className: 'views' }, ...['Findings', 'Story'].map(name =>
  el('button', { text: name, data: { view: name.toLowerCase() }, ariaPressed: String(state.view === name.toLowerCase()) })));

function storyView({ story }) {
  if (story.length === 0) return [el('h2', { text: 'No story to tell' }), el('p', { className: 'about', text: 'This recording has no traffic that we can assign to a device.' })];
  return [
    el('h2', { text: 'What the computer did' }),
    el('ol', { className: 'story' }, ...story.map((event, i) => el('li', { className: i === state.event ? 'on' : '' },
      el('button', { className: 'event', data: { event: i } }, el('time', { text: formatTime(event.at) }), el('b', { text: event.text })),
      el('p', {}, el('span', { className: 'sure', text: event.sure }), `. ${event.basis.replace(/ (?=[KM]?B$)/, '\u00a0')}. `,
        el('button', { className: 'show', text: 'Show packets', ariaLabel: `Show packets: ${event.text}`, data: { packetsOf: i } }))))),
    el('p', { className: 'legend', text: 'Sure: the packets show it. Likely: at least two signs point to it. Guess: only one sign does.' }),
  ];
}

function findingDetails(f) {
  const parts = [backButton(), el('h2', { text: f.title })];
  // Always the same number of dots, so not even the length of a password is given away.
  parts.push(el('div', { className: 'proof' }, ...f.proof.map(part =>
    typeof part === 'string' ? part : el('b', { text: passwordShown ? part.secret : '•••••••••••' }))));
  const secrets = f.proof.filter(part => typeof part !== 'string').length;
  if (secrets) {
    const what = !state.data.file ? 'the sample password' : secrets === 1 ? 'the password' : 'the passwords';
    parts.push(el('button', { className: 'reveal', id: 'reveal', text: `${passwordShown ? 'Hide' : 'Show'} ${what}` }));
  }
  for (const [title, text] of [['What happened', f.what], ['Why it matters', f.why], ['What to do', f.fix], ['How sure we are', f.sure]]) {
    parts.push(el('h3', { text: title }), el('p', { text }));
  }
  // A click on the map opens the finding first, so this is the way to the device.
  const node = state.data.nodes[f.node];
  if (node) parts.push(el('button', { className: 'reveal', text: `About ${node.name}`, data: { go: f.node } }));
  return parts;
}

function nodeDetails(key) {
  const { nodes, packets } = state.data;
  const node = nodes[key];
  const count = packets.filter(p => p.from === key || p.to === key).length;
  // A device tells its name itself, so it is a claim and not a proof.
  const name = node.deviceName ?? node.name;
  const facts = [
    node.deviceName && `Calls itself ${name}`,
    node.nameFrom && `Name from ${node.nameFrom}`,
    node.model && `Says about itself: ${node.model} (${node.modelFrom})`,
    node.sites?.length && `Sites on this device: ${node.sites.join(', ')}`,
  ].filter(Boolean);
  return [
    backButton(),
    el('h2', { text: node.name }),
    el('p', { className: 'lead', text: `${node.ip}, ${count.toLocaleString('en')} packets` }),
    ...facts.map(text => el('p', { className: 'lead', text })),
    el('p', { className: 'about', text: node.about }),
    ...node.maker ? [
      el('h3', { text: 'Network card' }),
      el('p', { text: node.maker }),
      el('p', { className: 'lead', text: `MAC address ${node.mac}. Its start shows who made the network card, not who owns the device.` }),
    ] : [],
  ];
}

function drawPanel() {
  const key = state.selected;
  const finding = state.data.findings[key];
  const isOverview = !key || state.event !== null; // the story stays open while an event is shown on the map
  const content = !isOverview ? finding ? findingDetails(finding) : nodeDetails(key)
    : state.view === 'story' ? storyView(state.data) : overview();
  $('panel').replaceChildren(...isOverview && state.data.story ? [viewSwitch()] : [], ...content);
  $('panel').scrollTop = 0;
}

/* ---------- selection ---------- */
export function select(key, seek = true) {
  state.selected = key || null;
  passwordShown = false;
  state.packet = null;
  state.event = null;
  const finding = state.data.findings[state.selected];
  if (finding && seek) state.time = Math.max(0, finding.at - 0.4 * state.data.speed);
  drawPanel();
  selectionChanged();
  drawTime();
}

// Moves the map and the timeline to an event of the story.
function showEvent(index) {
  const { story, speed } = state.data;
  const { node, at } = story[index];
  const { scrollTop } = $('panel');
  select(node, false);
  state.event = index;
  // While paused, stop with the first packet halfway along its line. Otherwise start just before it.
  state.time = Math.max(0, at + (state.playing ? -0.4 : 0.45) * speed);
  drawPanel();
  $('panel').scrollTop = scrollTop;
  $('panel').querySelector(`[data-event="${index}"]`).focus({ preventScroll: true });
  drawTime();
}

function showView(view) {
  state.view = view;
  select('');
  $('panel').querySelector(`[data-view="${view}"]`).focus();
}

// The node on the map that belongs to a finding or node key.
export const nodeOf = key => state.data.findings[key]?.node ?? key;

// A click on a device opens its finding if it has one.
export function selectNode(id) {
  const { findings } = state.data;
  const key = Object.keys(findings).find(k => findings[k].node === id);
  select(key || id);
}

/* ---------- timeline ---------- */
const BARS = 60;

function drawBars() {
  const { packets, length, file } = state.data;
  const parts = Array.from({ length: BARS }, () => ({ count: 0, bad: false }));
  for (const p of packets) {
    const part = parts[Math.min(BARS - 1, Math.floor(p.time / length * BARS))];
    part.count++;
    if (p.finding) part.bad = true;
  }
  const highest = Math.max(...parts.map(part => part.count));
  $('bars').replaceChildren(...parts.map(part => {
    const bar = el('i', { className: part.bad ? 'bad' : '' });
    // In real traffic one download would make all other bars invisible, the root softens that.
    const share = part.count / highest;
    bar.style.height = (file ? Math.sqrt(share) : share) * 100 + '%';
    return bar;
  }));
}

function drawMarks() {
  const { findings, length } = state.data;
  // Texts too close to each other would overlap. The most serious findings come first
  // and keep their place, the panel lists all of them.
  const marked = [];
  for (const [key, f] of Object.entries(findings)) {
    const isFree = marked.every(([, other]) => Math.abs(f.at - other.at) / length > 0.12);
    if (!state.data.file || isFree) marked.push([key, f]);
  }
  $('marks').replaceChildren(...marked.map(([key, f]) => {
    const mark = el('button', { text: f.short, data: { key }, ariaLabel: `${f.short} at ${formatTime(f.at)}` });
    mark.style.left = `clamp(60px, ${f.at / length * 100}%, 100% - 60px)`; // keeps the text inside
    return mark;
  }));
}

export function drawTime() {
  $('head').style.left = state.time / state.data.length * 100 + '%';
  $('clock').textContent = formatTime(state.time);
  // Leave the slider alone while someone is moving it.
  if (document.activeElement !== $('seek') || state.playing) $('seek').value = state.time;
}

function setPlaying(on) {
  state.playing = on;
  $('icon-pause').toggleAttribute('hidden', !on);
  $('icon-play').toggleAttribute('hidden', on);
  $('play').setAttribute('aria-label', on ? 'Pause' : 'Play');
}

/* ---------- packet list ---------- */
// Tens of thousands of table rows would freeze the page, so they are added while scrolling.
const ROWS_AT_ONCE = 300;
let matches = [];
let drawn = 0;
let only = null; // numbers of the packets of one event, null for all packets

function drawRows() {
  const { nodes, packets } = state.data;
  const query = $('find').value.toLowerCase();
  matches = [];
  packets.forEach((p, index) => {
    if (only && !only.has(index)) return;
    // In a group such as "5 others" the packet still knows its real name.
    const from = p.fromName ?? nodes[p.from].name;
    const to = p.toName ?? nodes[p.to].name;
    if ((from + to + p.type + p.info).toLowerCase().includes(query)) matches.push({ p, index, from, to });
  });
  drawn = 0;
  $('count').textContent = plural(matches.length, 'packet');
  $('every').hidden = !only;
  $('body').replaceChildren();
  $('rows').scrollTop = 0;
  drawMoreRows();
}

function drawMoreRows() {
  const next = matches.slice(drawn, drawn + ROWS_AT_ONCE);
  drawn += next.length;
  $('body').append(...next.map(({ p, index, from, to }) =>
    el('tr', { className: p.finding ? 'bad' : '', data: { index } },
      el('td', { text: p.time.toFixed(2) }),
      el('td', { text: `${from} \u2192 ${to}` }),
      el('td', { text: p.type }),
      el('td', { text: p.info }))));
}

function showSheet(on, packetNumbers = null) {
  only = packetNumbers && new Set(packetNumbers);
  $('sheet').hidden = !on;
  $('all').querySelector('.long').textContent = on ? 'Back to the map' : 'Show every packet';
  $('all').querySelector('.short').textContent = on ? 'Map' : 'Packets';
  $('all').setAttribute('aria-expanded', on);
  if (on) drawRows();
}

function openPacket(p) {
  setPlaying(false);
  showSheet(false);
  select(p.finding || (p.from === 'you' ? p.to : p.from), false);
  state.packet = p;
  state.time = p.time + 0.45 * state.data.speed; // the packet is halfway along its line
  drawTime();
}

/* ---------- labels over the map ---------- */
const labelDetails = n => !['device', 'router', 'server'].includes(n.kind) ? [] : [
  n.maker, n.nameFrom && n.ip !== n.name && n.ip?.split(', ')[0], n.nameFrom && `Name from ${n.nameFrom}`,
].filter(Boolean);

function drawLabels() {
  $('labels').replaceChildren(...Object.entries(state.data.nodes).map(([key, n]) =>
    el('button', { title: n.name, className: n.bad ? 'bad' : '', data: { node: key } },
      el('b', { text: n.name }), ...labelDetails(n).map(text => el('small', { text })))));
  // With a few devices there is room for the details, otherwise only the selected one shows them.
  $('labels').classList.toggle('few', Object.keys(state.data.nodes).length <= 4);
}

export function showMapError() {
  $('labels').replaceChildren(el('p', {
    className: 'no-webgl',
    text: 'The 3D map needs WebGL, which this browser has turned off. The findings and packet list still work.',
  }));
}

/* ---------- data ---------- */
function drawAll() {
  $('seek').max = state.data.length;
  $('seek').step = state.data.length / 600;
  drawBars();
  drawMarks();
  drawLabels();
  drawPanel();
  setPlaying(state.playing);
  drawTime();
}

// Shows a real file instead of the sample. Long recordings play faster and very short
// ones slower, so everything takes 10 to 60 seconds.
export function showCapture({ nodes, packets, findings, story }, duration, file) {
  const speed = Math.max(duration, 0.001) / Math.min(60, Math.max(10, duration));
  const length = duration + 1.1 * speed; // time for the last packet to arrive
  state.data = { nodes, packets, findings, story, length, speed, file };
  state.time = 0;
  state.playing = !reducedMotion;
  state.selected = null;
  state.packet = null;
  state.view = 'findings';
  state.event = null;
  $('subtitle').textContent = file.name;
  $('find').value = '';
  showSheet(false);
  drawAll();
  dataChanged();
}

/* ---------- start ---------- */
export function startUi() {
  $('panel').onclick = e => {
    const button = e.target.closest('button');
    if (!button) return;
    if (button.id === 'reveal') {
      passwordShown = !passwordShown;
      drawPanel();
      $('reveal').focus();
    } else if (button.dataset.view) showView(button.dataset.view);
    else if (button.dataset.event) showEvent(Number(button.dataset.event));
    else if (button.dataset.packetsOf) {
      const index = Number(button.dataset.packetsOf);
      showEvent(index);
      $('find').value = '';
      showSheet(true, state.data.story[index].packets);
    } else select(button.dataset.go);
  };
  $('labels').onclick = e => {
    const label = e.target.closest('button');
    if (label) selectNode(label.dataset.node);
  };
  $('marks').onclick = e => { if (e.target.dataset.key) select(e.target.dataset.key); };
  $('play').onclick = () => setPlaying(!state.playing);
  $('seek').oninput = e => { state.time = Number(e.target.value); drawTime(); };
  $('find').oninput = drawRows;
  $('rows').onscroll = () => {
    const { scrollTop, clientHeight, scrollHeight } = $('rows');
    if (drawn < matches.length && scrollTop + clientHeight > scrollHeight - 600) drawMoreRows();
  };
  $('every').onclick = () => showSheet(true);
  $('all').onclick = () => showSheet($('sheet').hidden);
  $('body').onclick = e => {
    const row = e.target.closest('tr');
    if (row) openPacket(state.data.packets[row.dataset.index]);
  };

  addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (!$('sheet').hidden) showSheet(false);
      else if (state.selected) select('');
    }
    if (e.key === ' ' && !/INPUT|BUTTON/.test(e.target.tagName)) {
      e.preventDefault();
      $('play').click();
    }
  });

  drawAll();
}
