// Panels, timeline and packet list.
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

function formatBytes(bytes) {
  if (bytes < 1000) return `${bytes} B`;
  return bytes < 1e6 ? `${(bytes / 1000).toFixed(1)} KB` : `${(bytes / 1e6).toFixed(1)} MB`;
}

/* ---------- findings panel ---------- */
const backButton = () =>
  el('button', { className: 'back', text: '← All findings', data: { go: '' } });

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
  return parts;
}

function nodeDetails(key) {
  const { nodes, packets } = state.data;
  const node = nodes[key];
  const count = packets.filter(p => p.from === key || p.to === key).length;
  return [
    backButton(),
    el('h2', { text: node.name }),
    el('p', { className: 'lead', text: `${node.ip}, ${count.toLocaleString('en')} packets` }),
    el('p', { className: 'about', text: node.about }),
  ];
}

function drawPanel() {
  const key = state.selected;
  const finding = state.data.findings[key];
  const content = !key ? overview() : finding ? findingDetails(finding) : nodeDetails(key);
  $('panel').replaceChildren(...content);
  $('panel').scrollTop = 0;
}

/* ---------- selection ---------- */
export function select(key, seek = true) {
  state.selected = key || null;
  passwordShown = false;
  state.packet = null;
  const finding = state.data.findings[state.selected];
  if (finding && seek) state.time = Math.max(0, finding.at - 0.4 * state.data.speed);
  drawPanel();
  selectionChanged();
  drawTime();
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

function drawRows() {
  const { nodes, packets } = state.data;
  const query = $('find').value.toLowerCase();
  matches = [];
  packets.forEach((p, index) => {
    // In a group such as "5 others" the packet still knows its real name.
    const from = p.fromName ?? nodes[p.from].name;
    const to = p.toName ?? nodes[p.to].name;
    if ((from + to + p.type + p.info).toLowerCase().includes(query)) matches.push({ p, index, from, to });
  });
  drawn = 0;
  $('count').textContent = matches.length.toLocaleString('en') + ' packets';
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

function showSheet(on) {
  $('sheet').hidden = !on;
  $('all').textContent = on ? 'Back to the map' : 'Show every packet';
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
function drawLabels() {
  $('labels').replaceChildren(...Object.entries(state.data.nodes).map(([key, n]) =>
    el('button', { text: n.name, title: n.name, className: n.bad ? 'bad' : '', data: { node: key } })));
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
export function showCapture({ nodes, packets, findings }, duration, file) {
  const speed = Math.max(duration, 0.001) / Math.min(60, Math.max(10, duration));
  const length = duration + 1.1 * speed; // time for the last packet to arrive
  state.data = { nodes, packets, findings, length, speed, file };
  state.time = 0;
  state.playing = !reducedMotion;
  state.selected = null;
  state.packet = null;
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
    } else select(button.dataset.go);
  };
  $('labels').onclick = e => { if (e.target.dataset.node) selectNode(e.target.dataset.node); };
  $('marks').onclick = e => { if (e.target.dataset.key) select(e.target.dataset.key); };
  $('play').onclick = () => setPlaying(!state.playing);
  $('seek').oninput = e => { state.time = Number(e.target.value); drawTime(); };
  $('find').oninput = drawRows;
  $('rows').onscroll = () => {
    const { scrollTop, clientHeight, scrollHeight } = $('rows');
    if (drawn < matches.length && scrollTop + clientHeight > scrollHeight - 600) drawMoreRows();
  };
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
