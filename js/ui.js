// Panels, timeline and packet list.
import { buildReport } from './analyst/report.js';
import { formatBytes } from './format.js';
import { REPOSITORY } from './links.js';
import { $, copyButton, el, formatTime, reducedMotion, saveFile, state } from './state.js';
import { showSheet, startTables } from './tables.js';

export { reducedMotion, state };

let passwordShown = false;
let selectionChanged = () => {};
export const onSelectionChange = fn => { selectionChanged = fn; };
const dataListeners = [];
export const onDataChange = fn => { dataListeners.push(fn); };
let startTour = () => {};

/* ---------- findings panel ---------- */
const backButton = () =>
  el('button', { className: 'back', text: state.view === 'story' ? '← Story' : '← All findings', data: { go: '' } });

// A list of buttons: a name and a short value.
const buttonList = entries => el('div', { className: 'list' }, ...entries.map(({ key, name, value }) =>
  el('button', { data: { go: key } }, el('b', { text: name }), el('span', { text: value }))));

const findingList = findings => buttonList(Object.entries(findings).map(([key, f]) =>
  ({ key, name: f.short, value: formatTime(f.at) })));

// For people who want to be shown around, and for those who want to read the code.
const firstSteps = () => el('p', { className: 'steps' },
  el('button', { text: 'Take the tour', data: { tour: '' } }),
  el('a', { href: REPOSITORY, target: '_blank', rel: 'noopener', text: 'Source code' }));

const sampleOverview = ({ findings }) => [
  el('h2', { text: 'Four things to look at' }),
  el('p', { className: 'lead', text: 'Plaintext reads a recording of network traffic and shows what is risky in it. Your file stays in your browser. This example is invented.' }),
  findingList(findings),
  firstSteps(),
];

function fileOverview({ nodes, findings, file }) {
  const count = Object.keys(findings).length;
  const devices = Object.entries(nodes).filter(([key]) => key !== 'you');
  return [
    el('h2', { text: count === 0 ? 'Nothing suspicious found' : count === 1 ? 'One thing to look at' : `${count} things to look at` }),
    el('p', { className: 'lead', text: file.facts[0] }),
    count ? findingList(findings) : el('p', {
      className: 'about',
      text: 'We looked for readable passwords, pages without HTTPS, port scans, false ARP messages, unusual DNS lookups, regular contacts, large uploads and old encryption. Other problems are possible, so this does not prove that everything is safe.',
    }),
    file.isDemo && firstSteps(),
    // Everything else waits here, so the first look is only about the findings.
    el('details', { className: 'more' }, el('summary', { text: 'Details and tools' }),
      ...file.facts.slice(1).map(text => el('p', { className: 'lead', text })),
      el('div', { className: 'tools' }, ...[
      ['data', 'Transferred data and files'], ['network', 'What your network tells about you'], ['talks', 'Conversations'],
      ['keys', 'Add keys to open your own HTTPS'], ['compare', 'Compare with an earlier recording'], ['report', 'Save a report'],
      ].map(([tool, text]) => el('button', { text, data: { tool } }))),
      el('h3', { text: 'Devices' }),
      buttonList(devices.map(([key, node]) => ({ key, name: node.name, value: formatBytes(node.bytes) })))),
  ].filter(Boolean);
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
        el('button', { className: 'show', text: 'Show packets', ariaLabel: `Show packets: ${event.text}`, data: { packetsOf: i } }),
        ...event.command ? [' ', copyButton('Copy command', event.command)] : [])))),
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
  if (f.command) {
    parts.push(el('h3', { text: 'Check it yourself' }), el('p', { text: 'This command finds the same packets in Kali. Put the name of your file in place of capture.pcap.' }),
      el('div', { className: 'proof', text: f.command }), copyButton('Copy command', f.command), ' ', copyButton('Copy Wireshark filter', f.filter));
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
  // Only the finding that is happening now has its name above the timeline.
  for (const mark of $('marks').children) {
    const passed = state.time - state.data.findings[mark.dataset.key].at;
    mark.classList.toggle('now', mark.dataset.key === state.selected || (!state.selected && passed >= -0.3 * state.data.speed && passed < 3 * state.data.speed));
  }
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
export function showCapture(map, duration, file, engine) {
  const speed = Math.max(duration, 0.001) / Math.min(60, Math.max(10, duration));
  const length = duration + 1.1 * speed; // time for the last packet to arrive
  state.data = { ...map, length, speed, file, engine };
  state.time = 0;
  state.playing = !reducedMotion;
  state.selected = null;
  state.packet = null;
  state.view = 'findings';
  state.event = null;
  $('subtitle').textContent = file.name;
  $('app').classList.add('own'); // now the next step is an own file, not the demo
  $('find').value = '';
  showSheet(false);
  drawAll();
  for (const listener of dataListeners) listener();
}

/* ---------- start ---------- */
let openTool = () => {};
export const onTool = fn => { openTool = fn; };
function useTool(tool) {
  if (tool === 'report') saveFile(buildReport(state.data), 'plaintext-report.md', 'text/markdown');
  else if (tool === 'keys' || tool === 'compare') openTool(tool);
  else showSheet(true, { view: tool });
}

export function startUi(tour) {
  startTour = tour;
  startTables(openPacket);
  $('panel').onclick = e => {
    const button = e.target.closest('button');
    if (!button) return;
    if (button.dataset.tour !== undefined) startTour(button);
    else if (button.id === 'reveal') {
      passwordShown = !passwordShown;
      drawPanel();
      $('reveal').focus();
    } else if (button.dataset.view) showView(button.dataset.view);
    else if (button.dataset.event) showEvent(Number(button.dataset.event));
    else if (button.dataset.packetsOf) {
      const index = Number(button.dataset.packetsOf);
      showEvent(index);
      $('find').value = '';
      showSheet(true, { numbers: state.data.story[index].packets });
    } else if (button.dataset.tool) useTool(button.dataset.tool);
    else if (button.classList.contains('link')) {
      // It does its own work.
    } else select(button.dataset.go);
  };
  $('labels').onclick = e => {
    const label = e.target.closest('button');
    if (label) selectNode(label.dataset.node);
  };
  $('marks').onclick = e => { if (e.target.dataset.key) select(e.target.dataset.key); };
  $('play').onclick = () => setPlaying(!state.playing);
  $('seek').oninput = e => { state.time = Number(e.target.value); drawTime(); };
  addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (!$('sheet').hidden) showSheet(false);
      else if (state.selected) select('');
    }
    if (e.key === ' ' && !/INPUT|BUTTON|SUMMARY|AUDIO/.test(e.target.tagName)) {
      e.preventDefault();
      $('play').click();
    }
  });

  drawAll();
}
