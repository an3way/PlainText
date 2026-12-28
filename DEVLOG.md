# Development log

How Plaintext was built, what was tested, and what the tests changed.

**Roles.** I lead the project: I decide what is built, set the rules, run the lab, make the recordings, check the results and approve each release. Claude Code, an AI assistant, writes the code under my direction.

## Stage 1: Project structure

The design sketch was split into separate files. Three.js and the fonts are stored in the project, so no other server learns who visits the site or can change its code.

## Stage 2: Reading recordings

The browser reads `.pcap` and `.pcapng` files itself. Lengths written in a file are never trusted, because a stranger could have made it.

**Tested with:** cut-off files, impossible lengths, files that are not recordings, and randomly damaged files. Each must give a clear message and never freeze the page.

## Stage 3: Decoding packets

Ethernet, IPv4, IPv6, TCP, UDP and DNS are decoded, and packets are grouped into connections. The site works out which computer made the recording.

**Tested with:** DNS names that point in circles, false sizes, reused ports, and recordings that start in the middle of a connection.

## Stage 4: Real traffic on the map

The map, the timeline and the packet list use the opened file. With many addresses, the busiest are shown and the rest form one group.

## Stage 5: The first four detectors

Passwords in plain text, sites without HTTPS, port scans and unusual DNS. Each detector is tested on dangerous traffic and on normal traffic, where it must stay silent.

**Lesson:** too many false positives lead to alert fatigue. People stop believing the alarms and miss a real one. This is why every finding says how certain it is.

## Stage 6: The lab and the demo

Two Kali Linux virtual machines in VirtualBox share an internal network, with no connection to the internet or the home network.

| Machine | Address | Job |
| --- | --- | --- |
| client | `10.0.0.1` | visits the site, scans, sends DNS lookups, records |
| server | `10.0.0.2` | runs an invented coffee shop without HTTPS |

### Case study: the scan that lasted 82.5 seconds

**Problem.** In the first lab recording, all four detectors found their problem, but the port scan was reported as lasting 82.5 seconds. It really took about 0.1.

**Cause.** The detector counted a normal visit to the coffee shop, 82 seconds earlier, as the start of the scan. The generated test traffic never contained a visit and a scan between the same two machines, so no test noticed.

**First fix.** A new test with a visit before and after a scan failed first, which proved that it catches the bug. The detector then kept only the attempts made while many ports were being tried.

**Second fix.** The next recording said 7.7 seconds: a sign-in 7 seconds after the scan fell into the same 10-second window. A second failing test was added, and repeated visits at the edges of a scan are now left out.

**Result.** All recordings report 0.1 seconds.

**Known limit.** A visit to a port that the scan did not try can still make it look longer.

**Lesson:** generated test data only contains the situations somebody thought of. Real recordings contain the others.

### The published demo

`demo/record.sh` makes the same recording each time: 253 packets in 21 seconds. A test makes sure that the demo always shows all four findings.

The demo also showed one computer as two places on the map, once by name and once by address. In a local network, an address with exactly one known name is now one place. Internet addresses are not merged, because one address can hold many sites.

## Stage 7: The story

The site describes a recording in at most 12 events.

**Design decision: when may the site say "Likely"?** I compared three rules and chose this one: at least two different signs must point to the same thing. A single sign is only a guess.

**What testing changed:**

- Raw packets, passwords included, left the map code in the first version. An older test caught it before release.
- A refused connection was described as "connected". Now the other side must have agreed (SYN-ACK).
- The evidence for the first contact included the later port scan. Now it shows only the first connection.
- "Signed in" now needs two signs: a user name next to the password, and an answer without an error.

**Lesson:** connections at regular times, called beaconing, can come from malware or from a harmless update check. The pattern alone does not prove which.

## Stage 8: Names of devices and sites

Local devices are named from DHCP, mDNS, LLMNR, NetBIOS and UPnP, and network cards from the public IEEE list. Sites are also named from TLS 1.2 certificates and QUIC.

- Random MAC addresses are recognised, and no maker is claimed for them.
- Sites on the internet get no maker, because their packets carry the MAC address of the router.
- Invisible characters are removed from names, because they could hide or reverse part of the text.

## Stages 9 to 17: Data, decryption and new detectors

| Area | Added |
| --- | --- |
| Data | Transferred files, form fields, "Follow stream", decoder |
| Decryption | TLS 1.2 and 1.3 with the user's own keys, HTTP/2 |
| Detectors | ARP spoofing, beaconing, large uploads, weak protection |
| Analysis | `tshark` commands, conversations, filter, report, network profile, comparison |
| Other protocols | Print jobs, MQTT, unencrypted calls |

**What testing changed:**

- The command for sites without HTTPS missed packets, because the Wireshark filter `http` only matches the last packet of a page. It was rewritten.
- In a simulated ARP attack, the map marked the real router as suspicious. Now only the suspect is marked.
- The RFC 8448 example failed at first. The code was right, and the script that copied the example had taken the wrong key.

## Verification

146 automated tests pass. Results were also compared with independent sources:

| What | Compared with | Result |
| --- | --- | --- |
| QUIC decryption | Examples in RFC 9001 | Match |
| TLS 1.3 decryption | Example in RFC 8448 | Match |
| Decrypted HTTPS, including HTTP/2 | `tshark` with the same keys | Same text |
| Site names from QUIC and TLS | `tshark` | Same names |
| TCP conversations | `tshark` | Same connections and packets |
| Commands shown with findings | `tshark` | Find the same packets |
| Transferred files | SHA-256 of the originals | Same |
| Audio of a call | `ffmpeg` | Same values |
| Network card makers | Wireshark | 58,631 of 59,111 agree, 6 differ, 474 left out on purpose |

Most recordings behind this table were generated. The four detectors from stage 5 were also tested on lab recordings between two machines.

### Next lab tests

- ARP spoofing with three virtual machines. So far it was tested with generated packets.
- Device names from a real DHCP exchange (`demo/names.sh`).
- The features of stages 9 to 17 between two machines. So far `demo/lab.py` was recorded inside one computer.
- The suggested commands in Kali Linux.
- The limits for beaconing and large uploads, which are first values.
