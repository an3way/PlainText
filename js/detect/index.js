// Runs all detectors. The most serious findings come first.
import { findPasswords } from './passwords.js';
import { findPortScans } from './portscan.js';
import { findStrangeDns } from './dns.js';
import { findPagesWithoutHttps } from './nohttps.js';

export const findProblems = traffic =>
  [findPasswords, findPortScans, findStrangeDns, findPagesWithoutHttps].flatMap(find => find(traffic));
