// Finds web pages that came without encryption.

const MAX_SHOWN = 4;

// Systems and browsers open these addresses themselves to check the internet connection.
const CONNECTION_CHECKS = ['captive.apple.com', 'detectportal.firefox.com', 'www.msftconnecttest.com', 'connectivitycheck.gstatic.com'];

export function findPagesWithoutHttps({ packets }) {
  const sites = new Map();
  const asked = new Map(); // connection → its last request
  for (const p of packets) {
    const c = p.connection;
    // Data inside one computer never crossed a network.
    if (!p.http || c.client.address === c.server.address) continue;
    if (p.http.method) {
      asked.set(c, p);
      continue;
    }
    // Many sites answer on HTTP only to send the browser to HTTPS (status 301 and similar).
    // So only a page that really arrived counts, not images or files for programs.
    const request = asked.get(c);
    const isPage = p.http.status >= 200 && p.http.status < 300 && /^text\/html/i.test(p.http.contentType ?? '');
    const place = c.host ?? c.server.address;
    if (!request || !isPage || CONNECTION_CHECKS.includes(place)) continue;
    if (!sites.has(place)) sites.set(place, []);
    sites.get(place).push(request, p);
  }

  return [...sites].map(([place, found]) => {
    const pages = [...new Set(found.filter(p => p.http.method).map(p => `${p.http.method} ${p.http.path.split('?')[0].slice(0, 80)}`))];
    return {
      kind: 'nohttps', filter: 'tcp.len > 0', // "http" alone would only find the last packet of a page
      title: 'A site was opened without HTTPS',
      short: 'No HTTPS',
      proof: [pages.slice(0, MAX_SHOWN).join('\n') + (pages.length > MAX_SHOWN ? `\nand ${pages.length - MAX_SHOWN} more` : '')],
      what: `${place} sent its pages unencrypted.`,
      why: 'Others on the network can see which pages you read, or change them on the way.',
      fix: 'Turn on HTTPS-only mode in your browser. For a device at home, look for an HTTPS option in its settings.',
      sure: 'Sure. The page itself can be read in the recording.',
      packets: found,
    };
  });
}
