// A second look at encrypted connections: what can still be read at their beginning.
import { readableMessages, readServerSide } from './handshake.js';
import { findInitials, readQuicHello } from './quic.js';
import { joinBytes } from './stream.js';
import { readHello } from './tls.js';

const HANDSHAKE_SIZE = 64 * 1024;

export async function openHandshakes(connections) {
  for (const c of connections) {
    const sent = c.list.filter(p => p.fromClient);
    if (c.tls) {
      const [hello] = readableMessages(joinBytes(sent, HANDSHAKE_SIZE).data);
      c.hello = hello?.type === 1 ? readHello(hello.data) : null;
      c.server.tls = readServerSide(joinBytes(c.list.filter(p => !p.fromClient), HANDSHAKE_SIZE).data);
      const [name] = c.server.tls?.certificate?.names ?? [];
      if (!c.serverName && name) {
        c.serverName = name;
        c.nameFrom = 'certificate';
      }
    } else if (c.protocol === 'UDP' && sent.some(p => findInitials(p.payload).length)) {
      c.quic = true;
      c.hello = await readQuicHello(sent.map(p => p.payload));
      if (c.hello?.serverName) {
        c.serverName = c.hello.serverName;
        c.nameFrom = 'QUIC';
      }
    }
  }
}
