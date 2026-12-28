// An optional tour of the demo: five short steps, each on something the page can prove.
import { REPOSITORY } from './links.js';
import { openDemo } from './open.js';
import { $, el, state } from './state.js';
import { showSheet } from './tables.js';
import { onDataChange, select } from './ui.js';

const keyOf = kind => Object.keys(state.data.findings).find(key => state.data.findings[key].kind === kind) ?? '';

export const STEPS = [
  {
    title: 'What you are looking at',
    text: 'A recording of network traffic between two virtual machines. Each moving dot is a packet. The list shows what to check first.',
    show: () => select(''),
  },
  {
    title: 'A password anyone could read',
    text: 'The login used HTTP, which has no encryption. You see the evidence first, then why it matters and how to fix it.',
    show: () => select(keyOf('password')),
  },
  {
    title: 'Someone looks for a way in',
    text: 'One computer tried 100 ports of the other. Each square is a port, and the white one answered. It is the web server on port 80.',
    show: () => select(keyOf('portscan')),
  },
  {
    title: 'A warning can be wrong',
    text: 'Long random names can mean that data leaves the network through DNS. Normal services use such names too, so every finding says how sure it is.',
    show: () => select(keyOf('dns')),
  },
  {
    title: 'Check it yourself',
    text: 'Here is every packet. Each finding also has a command that shows the same packets in Kali, so nothing has to be taken on trust.',
    show: () => { select(''); showSheet(true, { view: 'packets' }); },
  },
];

let step = -1; // -1 while the tour is closed
let opener = null; // gets the focus back at the end
let isLoading = false;

function close() {
  if (step < 0) return;
  step = -1;
  $('tour').hidden = true;
  $('app').classList.remove('touring');
  if (opener?.isConnected) opener.focus();
  else $('open').focus();
}

function go(next) {
  step = next;
  const { title, text, show } = STEPS[step];
  if (!$('sheet').hidden) showSheet(false);
  $('app').classList.add('touring'); // first, because the map makes room for the card
  show();
  const isLast = step === STEPS.length - 1;
  const heading = el('h2', { id: 'tour-title', text: title, tabIndex: -1 });
  const button = (label, onclick, className = '') => el('button', { text: label, onclick, className });
  $('tour').replaceChildren(
    el('div', { className: 'tour-top' }, el('span', { text: `${step + 1} of ${STEPS.length}` }), button('Close', close)),
    heading,
    el('p', { text }),
    el('div', { className: 'tour-end' },
      isLast && el('a', { href: REPOSITORY, target: '_blank', rel: 'noopener', text: 'Source code' }),
      step > 0 && button('Back', () => go(step - 1)),
      button(isLast ? 'Finish' : 'Next', () => { if (isLast) { showSheet(false); close(); select(''); } else go(step + 1); }, 'main')));
  $('tour').hidden = false;
  heading.focus({ preventScroll: true }); // so a screen reader reads the new step
}

export async function startTour(button) {
  if (isLoading) return;
  opener = button;
  isLoading = true;
  const isOpen = await openDemo();
  isLoading = false;
  if (isOpen) go(0);
}

export function prepareTour() {
  onDataChange(close); // another recording ends the tour
  // Before the other Escape keys of the page, so one press closes only the tour.
  addEventListener('keydown', e => {
    if (e.key !== 'Escape' || step < 0) return;
    e.stopImmediatePropagation();
    close();
  }, true);
}
