// Opening a file with the button or by dropping it on the page.
import { plural } from './format.js';
import { createEngine } from './engine.js';
import { $, state } from './state.js';
import { showSheet } from './tables.js';
import { onTool, showCapture } from './ui.js';

let reading = null; // the engine that is still reading a file
let current = null; // the engine of the recording on the page

function showNote(text) {
  $('note-text').textContent = text; // the file name is not ours, so never use HTML here
  $('note').hidden = !text;
}

// Facts for the panel next to the map.
function facts({ count, connections, startMs, duration }) {
  const lines = [`${plural(count, 'packet')} in ${plural(connections, 'connection')}${startMs === null ? '' : `, ${duration.toFixed(1)} s`}.`];
  if (startMs !== null) lines.push(`Recorded ${new Date(startMs).toLocaleString('en-GB')}.`);
  return lines;
}

// Things the person should know before trusting the map.
function remarks({ warning, skipped, loopback }) {
  const lines = [];
  if (warning) lines.push('Warning: ' + warning);
  if (skipped) lines.push(`${plural(skipped, 'packet')} of an unsupported kind left out.`);
  if (loopback) lines.push('This was recorded inside one computer (loopback), so it shows programs and no sites. To see sites, record Wi-Fi or Ethernet.');
  return lines.join('\n');
}

// Says if the file is open now.
async function openFile(file, about = [], isDemo = false) {
  reading?.stop(); // a newer file replaces one that is still being read
  const engine = reading = createEngine();
  showNote(`Reading ${file.name}…`);
  try {
    const { summary, map } = await engine.ask('open', { file });
    current?.stop();
    current = engine;
    showNote(remarks(summary));
    showCapture(map, summary.duration ?? 0, { name: file.name, facts: [...about, ...facts(summary)], isDemo }, engine);
    return true;
  } catch (err) {
    engine.stop(); // the recording on the page stays open
    showNote(`${file.name}\n${err.message}`);
    return false;
  } finally {
    if (reading === engine) reading = null;
  }
}

/* ---------- keys and comparison ---------- */
async function addKeys(file) {
  showNote('Opening your connections…');
  try {
    const { result, ...tables } = await state.data.engine.ask('keys', { file });
    Object.assign(state.data, tables);
    showNote([
      `${plural(result.opened, 'connection')} opened with your keys. They stay in the memory of this tab. Never share a key file: with it everybody can read the recording.`,
      result['no key'] && `${plural(result['no key'], 'connection')} without a fitting key.`,
      result['unsupported cipher'] && `${plural(result['unsupported cipher'], 'connection')} with a cipher that is not supported, for example ChaCha20.`,
      result['nothing opened'] && `${plural(result['nothing opened'], 'connection')} could not be opened. The keys or some packets are damaged.`,
    ].filter(Boolean).join('\n'));
    if (result.opened) showSheet(true, { view: 'data' });
  } catch (err) {
    showNote(err.message);
  }
}

async function compareWith(file) {
  showNote(`Reading ${file.name}…`);
  try {
    state.data.compare = { name: file.name, ...await state.data.engine.ask('compare', { file }) };
    showNote('');
    showSheet(true, { view: 'compare' });
  } catch (err) {
    showNote(`${file.name}\n${err.message}`);
  }
}

// The demo is a real recording from our own virtual machines, read like any other file.
export async function openDemo() {
  showNote('Loading the demo…');
  try {
    const response = await fetch(new URL('../samples/demo.pcap', import.meta.url));
    if (!response.ok) throw new Error(`Status ${response.status}`);
    const file = new File([await response.blob()], 'Demo recording');
    return await openFile(file, ['Someone signs in to a coffee shop, then checks the shop’s computer (10.0.0.2) for open ports and looks up strange names. Recorded in two virtual machines with an invented password.'], true);
  } catch (err) {
    console.error(err);
    showNote('The demo could not be loaded. Check your connection and try again.');
    return false;
  }
}

export function startOpening() {
  $('demo').onclick = openDemo;
  $('open').onclick = () => $('file').click();
  $('file').onchange = () => {
    const [file] = $('file').files;
    if (file) openFile(file);
    $('file').value = ''; // so the same file can be chosen again
  };
  onTool(tool => $(tool === 'keys' ? 'keys' : 'earlier').click());
  for (const [id, use] of [['keys', addKeys], ['earlier', compareWith]]) {
    $(id).onchange = () => {
      const [file] = $(id).files;
      if (file) use(file);
      $(id).value = '';
    };
  }
  $('note-close').onclick = () => { $('note').hidden = true; };

  const setDropping = on => $('app').classList.toggle('dropping', on);
  addEventListener('dragover', e => {
    e.preventDefault(); // otherwise the browser would open the file itself
    setDropping(e.dataTransfer.types.includes('Files'));
  });
  addEventListener('dragleave', e => { if (!e.relatedTarget) setDropping(false); });
  addEventListener('drop', e => {
    e.preventDefault();
    setDropping(false);
    const [file] = e.dataTransfer.files;
    if (file) openFile(file);
  });
}
