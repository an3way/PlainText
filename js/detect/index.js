// Runs all detectors. The most serious findings come first.
import { findPasswords } from './passwords.js';
import { findArpSpoofing } from './arp.js';
import { findBeacons } from './beacons.js';
import { findUploads } from './uploads.js';
import { findWeakProtection } from './weak.js';
import { findPortScans } from './portscan.js';
import { findStrangeDns } from './dns.js';
import { findPagesWithoutHttps } from './nohttps.js';

export const findProblems = traffic =>
  [findPasswords, findArpSpoofing, findPortScans, findStrangeDns, findWeakProtection, findUploads, findBeacons, findPagesWithoutHttps].flatMap(find => find(traffic));
