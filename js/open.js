// Opening a file with the button or by dropping it on the page.
import { showCapture } from './ui.js';

const $ = id => document.getElementById(id);

let worker = null;

function showNote(text) {
  $('note-text').textContent = text; // the file name is not ours, so never use HTML here
  $('note').hidden = !text;
}

const plural = (count, word) => `${count.toLocaleString('en')} ${word}${count === 1 ? '' : 's'}`;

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

function openFile(file, about = []) {
  worker?.terminate(); // a newer file replaces one that is still being read
  showNote(`Reading ${file.name}…`);
  worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  const finish = text => {
    showNote(text);
    worker.terminate();
    worker = null;
  };
  worker.onmessage = ({ data: { error, summary, map } }) => {
    if (error) return finish(`${file.name}\n${error}`);
    finish(remarks(summary));
    showCapture(map, summary.duration ?? 0, { name: file.name, facts: [...about, ...facts(summary)] });
  };
  worker.onerror = () => finish(`${file.name}\nThis file could not be read.`);
  worker.postMessage(file);
}

// The demo is a real recording from our own virtual machines, read like any other file.
async function openDemo() {
  showNote('Loading the demo…');
  try {
    const response = await fetch(new URL('../samples/demo.pcap', import.meta.url));
    if (!response.ok) throw new Error(`Status ${response.status}`);
    const file = new File([await response.blob()], 'Demo recording');
    openFile(file, ['Someone signs in to a coffee shop, then checks the shop’s computer (10.0.0.2) for open ports and looks up strange names. Recorded in two virtual machines with an invented password.']);
  } catch (err) {
    console.error(err);
    showNote('The demo could not be loaded. Check your connection and try again.');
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
