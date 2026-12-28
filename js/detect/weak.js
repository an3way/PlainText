// Old or weak protection: TLS 1.0 and 1.1, expired certificates, Telnet, FTP and SMBv1.
import { latin1 } from '../parse/stream.js';

const MAX_SHOWN = 5;
const date = seconds => new Date(seconds * 1000).toISOString().slice(0, 10);
const fromServer = c => c.list.filter(p => !p.fromClient && p.size > 0);
const startsWith = (packets, pattern) => packets.length > 0 && pattern.test(latin1(packets[0].payload.subarray(0, 64)));

const isOldTls = c => ['SSL 3.0', 'TLS 1.0', 'TLS 1.1'].includes(c.server.tls?.version);
function badDates(c) {
  const certificate = c.server.tls?.certificate;
  const now = c.list[0].seconds; // the time of the recording, not of today
  if (!certificate || now === null) return null;
  if (certificate.notAfter !== null && now > certificate.notAfter) return `expired on ${date(certificate.notAfter)}`;
  if (certificate.notBefore !== null && now < certificate.notBefore) return `valid from ${date(certificate.notBefore)}`;
  return null;
}

const CHECKS = [
  {
    filter: 'tls.handshake.type == 2', test: isOldTls, line: c => c.server.tls.version, short: 'Old TLS', title: 'Old encryption is still in use',
    what: 'The server agreed to a TLS version that was retired in 2021.',
    why: 'The old versions have known weak points. An attacker on the way may be able to use them.',
    fix: 'Update the program or the device. If it is your server, turn off everything below TLS 1.2.',
    sure: 'Sure. The server names the version in its answer.',
  },
  {
    filter: 'tls.handshake.type == 11 || tls.handshake.type == 2', test: badDates, line: badDates, short: 'Bad certificate', title: 'A certificate was not valid at that time',
    what: 'The server showed a certificate outside its dates.',
    why: 'The certificate proves that you talk to the right server. If people get used to warnings, they also accept a false one.',
    fix: 'If it is your server, renew the certificate. Otherwise don’t enter passwords there.',
    sure: 'Sure about the dates, if the clock of the recording computer was right. In TLS 1.3 certificates are encrypted, so we cannot check them.',
  },
  {
    test: c => c.server.port === 23 && fromServer(c).length > 0, line: () => 'Telnet', short: 'Telnet', title: 'Telnet is in use',
    what: 'Someone controlled a device with Telnet, which has no encryption.',
    why: 'Everybody on the way can read all commands and the password.',
    fix: 'Use SSH instead, and turn Telnet off.',
    sure: 'Quite sure. The device answered on the port of Telnet.',
  },
  {
    test: c => c.server.port === 21 && startsWith(fromServer(c), /^220[ -]/), line: () => 'FTP', short: 'FTP', title: 'FTP is in use',
    what: 'Files or commands were sent with FTP, which has no encryption at the start.',
    why: 'Everybody on the way can read the password and the files.',
    fix: 'Use SFTP or HTTPS instead.',
    sure: 'Sure. The server greets like an FTP server. Some servers switch to encryption after that.',
  },
  {
    // Clients still offer version 1 to find old devices. Only the answer shows that it is really used.
    test: c => [139, 445].includes(c.server.port) && startsWith(fromServer(c), /^[^]{4}\xffSMB/), line: () => 'SMB version 1', short: 'SMBv1', title: 'Very old file sharing is in use',
    what: 'A device shares files with SMB version 1.',
    why: 'WannaCry spread through a hole in this version in 2017.',
    fix: 'Update the device and turn SMBv1 off.',
    sure: 'Sure. The device answered with this version.',
  },
];

export function findWeakProtection({ connections }) {
  const crossed = connections.filter(c => c.protocol === 'TCP' && c.client.address !== c.server.address);
  return CHECKS.flatMap(({ test, line, ...texts }) => {
    const found = crossed.filter(test);
    if (!found.length) return [];
    const lines = [...new Set(found.map(c => `${c.serverName ?? c.server.address}, port ${c.server.port}: ${line(c)}`))];
    const rest = lines.length > MAX_SHOWN ? `\nand ${lines.length - MAX_SHOWN} more` : '';
    return { kind: 'weak', ...texts, proof: [lines.slice(0, MAX_SHOWN).join('\n') + rest], packets: found.map(c => fromServer(c)[0]) };
  });
}
