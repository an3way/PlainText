// The report as a Markdown file. Secrets never get into it.
const time = seconds => `${Math.floor(seconds / 60)}:${String(Math.floor(seconds % 60)).padStart(2, '0')}`;

// Text from a recording could contain Markdown or HTML, so it must not have a meaning in the report.
const plain = text => String(text ?? '').replace(/\s+/g, ' ').replace(/[\\`*_{}[\]<>#|!&~]/g, '\\$&');
function code(text) {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map(match => match[0].length));
  const fence = '`'.repeat(longest + 1);
  return `${fence}text\n${text}\n${fence}`;
}

export function buildReport({ findings, story, file }, now = new Date()) {
  const list = Object.values(findings);
  const lines = [
    '# Traffic report', '', `Recording: ${plain(file.name)}  `, `Written: ${now.toISOString().slice(0, 10)}`, '', ...file.facts.map(fact => `- ${plain(fact)}`), '',
    'Passwords and tokens are left out. Names and addresses are not, so think before you share this file.', '',
    '## Findings', '',
  ];
  if (!list.length) lines.push('Nothing suspicious found. This does not prove that everything is safe.', '');
  for (const f of list) {
    lines.push(`### ${plain(f.title)}`, '', `At ${time(f.at)}. ${plain(f.what)}`, '',
      code(f.proof.map(part => typeof part === 'string' ? part : '[hidden]').join('')), '',
      `**Why it matters:** ${plain(f.why)}`, '', `**What to do:** ${plain(f.fix)}`, '', `**How sure we are:** ${plain(f.sure)}`, '');
    if (f.command) lines.push('Check it yourself:', '', code(f.command), '');
  }
  if (story?.length) {
    lines.push('## Story', '');
    for (const event of story) lines.push(`- ${time(event.at)} ${plain(event.text)}. ${event.sure}. ${plain(event.basis)}.`);
    lines.push('');
  }
  lines.push('Sure: the packets show it. Likely: at least two signs point to it. Guess: only one sign does.', '');
  return lines.join('\n');
}
