// Panels, timeline and packet list.
import { END, nodes, packets, findings } from './sample.js';

const $ = id => document.getElementById(id);

export const reducedMotion = matchMedia('(prefers-reduced-motion:reduce)').matches;

// What the person is looking at. scene.js reads this on every frame.
export const state = {
  time: reducedMotion ? 23.8 : 0,
  playing: !reducedMotion,
  selected: null, // key of a finding or a node, null for the overview
};

let passwordShown = false;
let selectionChanged = () => {};
export const onSelectionChange = fn => { selectionChanged = fn; };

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

const formatTime = seconds => '0:' + String(Math.min(59, seconds | 0)).padStart(2, '0');

/* ---------- findings panel ---------- */
const backButton = () => el('button', { className: 'back', text: '← All findings', data: { go: '' } });

function overview() {
  const list = el('div', { id: 'list' });
  for (const [key, f] of Object.entries(findings)) {
    const button = el('button', { data: { go: key } }, el('i'), f.short, el('span', { text: formatTime(f.at) }));
    button.style.setProperty('--c', f.color);
    list.append(button);
  }
  return [
    el('h2', { text: 'Four things to look at' }),
    el('p', { className: 'lead', text: `${packets.length} packets in one minute. Most were encrypted or routine.` }),
    list,
  ];
}

function findingDetails(f) {
  const parts = [backButton(), el('h2', { text: f.title })];
  const proof = el('div', { className: 'proof', text: f.proof });
  parts.push(proof);
  if (f.secret) {
    proof.append(el('b', { text: passwordShown ? f.secret : '•••••••••••' }));
    parts.push(el('button', { className: 'reveal', id: 'reveal', text: `${passwordShown ? 'Hide' : 'Show'} the sample password` }));
  }
  for (const [title, text] of [['What happened', f.what], ['Why it matters', f.why], ['What to do', f.fix]]) {
    parts.push(el('h3', { text: title }), el('p', { text }));
  }
  return parts;
}

function nodeDetails(key) {
  const node = nodes[key];
  const count = packets.filter(p => p.from === key || p.to === key).length;
  return [
    backButton(),
    el('h2', { text: node.name }),
    el('p', { className: 'lead', text: `${node.ip}, ${count} packets` }),
    el('p', { className: 'about', text: node.about }),
  ];
}

function drawPanel() {
  const key = state.selected;
  const content = !key ? overview() : findings[key] ? findingDetails(findings[key]) : nodeDetails(key);
  $('panel').replaceChildren(...content);
  $('panel').scrollTop = 0;
}

/* ---------- selection ---------- */
export function select(key, seek = true) {
  state.selected = key || null;
  passwordShown = false;
  const finding = findings[state.selected];
  if (finding && seek) state.time = Math.max(0, finding.at - 0.4);
  drawPanel();
  selectionChanged();
  drawTime();
}

// The node on the map that belongs to a finding or node key.
export const nodeOf = key => findings[key] ? findings[key].node : key;

// A click on a device opens its finding if it has one.
export function selectNode(id) {
  const key = Object.keys(findings).find(k => findings[k].node === id);
  select(key || id);
}

/* ---------- timeline ---------- */
function drawBars() {
  const seconds = Array.from({ length: END }, () => ({ count: 0, bad: false }));
  for (const p of packets) {
    const second = seconds[Math.min(END - 1, p.time | 0)];
    second.count++;
    if (p.finding) second.bad = true;
  }
  const highest = Math.max(...seconds.map(s => s.count));
  $('bars').replaceChildren(...seconds.map(s => {
    const bar = el('i', { className: s.bad ? 'bad' : '' });
    bar.style.height = s.count / highest * 100 + '%';
    return bar;
  }));
}

function drawMarks() {
  $('marks').replaceChildren(...Object.entries(findings).map(([key, f]) => {
    const mark = el('button', { text: f.short, data: { key }, ariaLabel: `${f.short} at ${formatTime(f.at)}` });
    mark.style.left = f.at / END * 100 + '%';
    return mark;
  }));
}

export function drawTime() {
  $('head').style.left = state.time / END * 100 + '%';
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
function drawRows() {
  const query = $('find').value.toLowerCase();
  const rows = [];
  packets.forEach((p, index) => {
    const from = nodes[p.from].name;
    const to = nodes[p.to].name;
    if (!(from + to + p.type + p.info).toLowerCase().includes(query)) return;
    rows.push(el('tr', { className: p.finding ? 'bad' : '', data: { index } },
      el('td', { text: p.time.toFixed(2) }),
      el('td', { text: `${from} → ${to}` }),
      el('td', { text: p.type }),
      el('td', { text: p.info })));
  });
  $('count').textContent = rows.length + ' packets';
  $('body').replaceChildren(...rows);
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
  state.time = p.time + 0.45; // the packet is halfway along its line
  drawTime();
}

/* ---------- labels over the map ---------- */
function drawLabels() {
  $('labels').replaceChildren(...Object.entries(nodes).map(([key, n]) =>
    el('button', { text: n.name, className: n.bad ? 'bad' : '', data: { node: key } })));
}

export function showMapError() {
  $('labels').replaceChildren(el('p', {
    className: 'no-webgl',
    text: 'The 3D map needs WebGL, which this browser has turned off. The findings and packet list still work.',
  }));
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
  $('all').onclick = () => showSheet($('sheet').hidden);
  $('body').onclick = e => {
    const row = e.target.closest('tr');
    if (row) openPacket(packets[row.dataset.index]);
  };

  let noteTimer;
  $('open').onclick = () => {
    $('note').hidden = false;
    clearTimeout(noteTimer);
    noteTimer = setTimeout(() => { $('note').hidden = true; }, 6000);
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

  drawBars();
  drawMarks();
  drawLabels();
  drawPanel();
  setPlaying(state.playing);
  drawTime();
}
