// Opening a file with the button or by dropping it on the page.
const $ = id => document.getElementById(id);

let worker = null;

function showNote(text) {
  $('note-text').textContent = text; // the file name is not ours, so never use HTML here
  $('note').hidden = false;
}

function describe(name, { format, count, startMs, duration, warning }) {
  const lines = [name];
  if (warning) lines.push('Warning: ' + warning);
  lines.push(`${count.toLocaleString('en')} ${count === 1 ? 'packet' : 'packets'}, ${format} format`);
  if (startMs !== null) {
    lines.push(`Starts ${new Date(startMs).toLocaleString('en-GB')}, lasts ${duration.toFixed(1)} s`);
  }
  lines.push('', 'The map still shows sample traffic. Your file stays in this browser.');
  return lines.join('\n');
}

function openFile(file) {
  worker?.terminate(); // a newer file replaces one that is still being read
  showNote(`Reading ${file.name}…`);
  worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  const finish = text => {
    showNote(text);
    worker.terminate();
    worker = null;
  };
  worker.onmessage = ({ data }) => finish(data.error ? `${file.name}\n${data.error}` : describe(file.name, data.summary));
  worker.onerror = () => finish(`${file.name}\nThis file could not be read.`);
  worker.postMessage(file);
}

export function startOpening() {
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
