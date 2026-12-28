// What the person is looking at, and small helpers for the page.
import { sample } from './sample.js';

export const reducedMotion = matchMedia('(prefers-reduced-motion:reduce)').matches;

// scene.js reads this on every frame.
export const state = {
  data: sample, // nodes, packets, findings, length in seconds, playback speed
  time: reducedMotion ? 23.8 : 0,
  playing: !reducedMotion,
  selected: null, // key of a finding or a node, null for the overview
  packet: null, // the packet chosen in the list
  view: 'findings', // what the panel shows: 'findings' or 'story'
  event: null, // number of the chosen event in the story
};

export const $ = id => document.getElementById(id);

// Creates an element. Text goes through textContent, so packet data can never become HTML.
export function el(tag, { text, className, data, ...props } = {}, ...children) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  Object.assign(node.dataset, data);
  Object.assign(node, props);
  node.append(...children.filter(child => child !== null && child !== undefined && child !== false));
  return node;
}

export function formatTime(seconds) {
  const whole = Math.max(0, Math.floor(Math.min(seconds, state.data.length - 0.01)));
  const two = n => String(n).padStart(2, '0');
  const hours = Math.floor(whole / 3600);
  const minutes = Math.floor(whole / 60) % 60;
  return (hours ? `${hours}:${two(minutes)}` : minutes) + ':' + two(whole % 60);
}

const DOTS = '•••••••••••'; // always the same number, so not even the length is given away

// Text with hidden parts. A click on the dots shows or hides one of them.
export const withSecrets = parts => parts.map(part => {
  if (typeof part === 'string') return part;
  const button = el('button', { className: 'secret', text: DOTS, title: 'Show', ariaLabel: 'Show the hidden text' });
  button.onclick = () => {
    const isHidden = button.textContent === DOTS;
    button.textContent = isHidden ? part.secret : DOTS;
    button.title = isHidden ? 'Hide' : 'Show';
    button.ariaLabel = isHidden ? null : 'Show the hidden text';
  };
  return button;
});

export function saveFile(data, name, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data], { type }));
  el('a', { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export function copyButton(label, text) {
  const button = el('button', { className: 'link', text: label });
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Could not copy';
    }
    setTimeout(() => { button.textContent = label; }, 1500);
  };
  return button;
}
