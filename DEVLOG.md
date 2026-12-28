# Stage records

How Plaintext was built, including what went wrong. The site is made in stages, and each one is checked before the next begins.

**Who did what:** I lead the project: I choose what to build, set the rules, run the lab machines, make the recordings and approve everything before it is published. The code is written by Claude Code, an AI assistant, under my direction. I question the parts I do not know and sum up the main ideas of each stage in my own words before moving on.

## Stage 1: Split the design sketch into files

- The one-page sketch became separate files for styles, the 3D scene and the panels.
- Three.js and the fonts are stored in the project, not loaded from another server. No other server learns who visits the site or can change its code.

## Stage 2: Read the file

- The browser reads `.pcap` and `.pcapng` files itself. Nothing is uploaded.
- The parser does not trust the lengths written in a file, because a stranger could have made it.
- **Tested with:** cut-off files, impossible lengths, files that are not captures, and randomly damaged files. They must give a clear message and never freeze the page.

## Stage 3: Decode the packets

- Ethernet, IPv4, IPv6, TCP, UDP and DNS are decoded, and packets are grouped into connections.
- The site works out which computer made the recording.
- **Tested with:** DNS names that jump in circles, false sizes, reused ports, and recordings that start in the middle of a connection.

## Stage 4: Show real traffic on the map

- The map, the timeline and the packet list use data from the opened file.
- With many addresses, the biggest are shown and the rest become one group.
- Names of HTTPS sites come from the start of the encrypted connection, if they are visible there.

## Stage 5: Find problems

- Four detectors: passwords in plain text, pages without HTTPS, port scans and unusual DNS lookups.
- Every detector is tested on dangerous traffic and on normal traffic, where it must stay silent.
- Every finding shows its proof and says how sure it is.
- **What I learned:** a false positive is an alarm when nothing happened. After too many of them, people stop believing the alarms, ignore a real one, and a small problem grows into a big one. This is called alert fatigue.

## Stage 6: Record a real demo (in progress)

### The lab

Two Kali Linux virtual machines in VirtualBox share an internal network. It has no internet and no connection to the home network.

| Machine | Address | Job |
| --- | --- | --- |
| client | `10.0.0.1` | visits the site, scans, sends DNS lookups, records |
| server | `10.0.0.2` | runs Mugglow, an invented coffee shop without HTTPS (`demo/coffee.py`) |

The login is invented too.

### Test 1: the first recording

The client recorded its own traffic with `tcpdump` and did three things:

1. Signed in to the coffee shop over HTTP.
2. Scanned ports 1 to 100 of the server with `nmap`.
3. Looked up 15 long random names with `dig`.

Result: 269 packets, and all four detectors found their problem.

| Finding | What the site showed | Correct? |
| --- | --- | --- |
| Password in plain text | the invented user name and password | yes |
| Port scan | 100 ports, 1 open, "in 82.5 seconds" | **wrong time** |
| Unusual DNS | 15 random names under `updates.test` | yes |
| No HTTPS | `GET /` and `POST /login` | yes |

### The bug it found

The scan really took about 0.1 seconds. The detector had counted the normal visit to the coffee shop, 82 seconds earlier, as the start of the scan. The generated test traffic never had a normal visit and a scan between the same two machines, so no test noticed.

How it was fixed:

1. A new test with a normal visit before and after a scan. It failed, which proved that it catches the bug.
2. The detector now keeps only the attempts made while many ports were being tried.
3. All 53 tests pass, and the same recording now says "0.1 seconds". Three ordinary recordings still give no findings.

**Lesson:** generated test data only contains the situations somebody thought of. Real recordings contain the others.

### Test 2: the fix was not complete

In the second recording, the sign-in came about 7 seconds after the scan. The site said "in 7.7 seconds": the visit was inside the 10-second window that the detector looks at, so it was counted again.

- A second new test, with visits 5 seconds before and after a scan, failed first.
- The detector now leaves out repeated visits at the edges of a scan. Both recordings say "0.1 seconds", and all 54 tests pass.
- **Known limit:** if the visit goes to a port that the scan did not try, it can still make the scan look longer.

This recording also had a mistyped password and no visit to the front page, so it is not used as the demo. The steps are now in a script, `demo/record.sh`, so that anyone can repeat the same recording.

### Test 3: the recording used as the demo

The script made a recording of 21 seconds with 253 packets: one sign-in, one scan and 15 DNS lookups. All four findings are correct, and the scan time is 0.1 seconds.

- The file is `samples/demo.pcap`. It was checked for real names before it was added.
- The "Demo" button opens it with the same code that reads any other file.
- A new test makes sure that the demo always shows the four findings. All 55 tests pass.
- The button was tried in a real browser, on a wide screen and at phone size.

### One computer shown as two

On the map of the demo, `mugglow.test` and `10.0.0.2` stood apart, although they are the same computer. The name is only visible when the browser asks for a page. The scan and the DNS lookups contain just the address.

- In the local network, an address with exactly one known name is now one place on the map.
- Internet addresses are not merged, because one address can hold many sites and the name would be a guess.
- Tests cover both cases, and the demo test checks that only one other computer is shown. All 57 tests pass.

### Smaller problems

- The first DNS command did nothing, because `openssl` was typed as `openss1`, with the digit 1. In the terminal font they look almost the same.
- Fixing that left more than four quiet minutes in the recording, so the demo was recorded again.

## Small changes before stage 7

- With up to four devices on the map, the camera comes closer and centres them in the free space. The distance is calculated in `js/camera.js` and tested from every side.
- "Open a capture" is back on phones. The three buttons use shorter words there, so they fit in one line.

## Stage 7: Tell the recording as a story

`js/story.js` turns the traffic into at most 12 events: first contacts, large transfers, connections on a timer, and the findings at their place in time.

**The rule for "Likely":** I chose between three rules. Mine is that at least two different signs must point to the same thing. One sign is only a guess. The other two were one very strong sign, or a hint such as a name or port in the packets.

What the tests and real recordings changed:

- **Raw packets almost reached the page.** The first version returned them from the map code, passwords included. An older test for hidden passwords failed and showed it. Now they never leave that code.
- **"Connected" was not always true.** A refused connection was also called connected. Now the other side must have agreed (SYN-ACK).
- **The evidence was too wide.** The first contact in the demo listed 100 ports, because the later scan was counted too. Now it shows only the first connection.
- **Traffic inside one computer** got the words "it could be a video". Three private recordings showed that this makes no sense there.
- **A sign-in needs two signs:** a user name next to the password, and an answer without an error. Otherwise the story only says that a password was sent.

**What I learned:** connections at regular times are only signs. They can come from malware, but also from something harmless, such as a check for updates. Regular connections like these are called beaconing.

**Known limits:** a site can answer "wrong password" without an error code, so "signed in" is never more than likely. The invented sample on the start page has no story, because there are no real packets behind it. The limits for size and time are first values and need more recordings.

All 70 tests pass, and the view was tried in a real browser, on a wide screen and at phone size.

## Stage 8: Exact names

### Part 1: Who made the network card

- The public list of the IEEE is shortened by a script and stored in the project. It is loaded only when a file is opened.
- Random MAC addresses are named as such. Phones often use them.
- Sites on the internet get no maker. Their packets carry the MAC address of the router, so the name would be wrong.
- **Compared with Wireshark:** 58,631 of its 59,111 entries have the same maker, 6 differ, and 474 are left out on purpose. The comparison showed that a fourth, older list of the IEEE was missing, and that some names still had codes such as `&amp;` in them.

### Part 2: What devices call themselves

- Names come from DHCP, mDNS, LLMNR, NetBIOS and UPnP, in this order. The map says where a name comes from.
- One network card is one device, with all its IPv4 and IPv6 addresses. Two devices with the same name stay two.
- Invisible characters are removed from names, because they could hide or turn around a part of the text.
- **Checked so far:** 90 tests, including damaged messages, and invented messages that tshark reads in the same way. My own recordings contain no DHCP.
- **Still open:** a recording in the lab with real DHCP. The script for it is `demo/names.sh`, and it has not been run yet.

### Parts 3 and 4: Certificates and QUIC

- The examples from RFC 9001 pass. On a private recording, the 7 names from QUIC, the 4 from TLS and the number of certificates (3) are the same as in tshark.
- A field for encrypted names (ECH) only gets the words "may be hidden", because browsers often send it empty.

## Stages 9 to 17: Data, keys, attacks and more

Built in one go. The order was 9 and 10, 12 and 13, 16 and 17, then 11, 14 and 15.

**Checked against other programs:**

| What | Compared with | Result |
| --- | --- | --- |
| Decrypted HTTPS, five kinds including HTTP/2 | tshark with the same keys | Same text |
| TLS 1.3 | Example from RFC 8448 | Passes |
| Printed PDF and downloaded PNG | SHA-256 of the sent files | Same |
| Voice of a call, both G.711 kinds | ffmpeg | Same values |
| Commands of all findings and events that have one | tshark | Find all our packets |
| TCP conversations | tshark | Same number of conversations and packets |
| New detectors on three private recordings | | No findings |

Most of these recordings were generated. `demo/lab.py` was also recorded for real, inside one computer: files, keys, print job, lamp and call came out right.

**What the checks found:**

- The first run of the RFC 8448 example failed. The code was right: the script that copied the example had taken the wrong key.
- The command for pages without HTTPS missed packets, because `http` in Wireshark only matches the last packet of a page. The command for passwords only knew one protocol at a time.
- In an ARP attack the map marked the real router as an unknown, suspicious device. Only the suspect is marked now.

**Known limits:** the limits for beacons and uploads are first values. Systems and browsers are recognised by a few own rules, so they are only guesses. The list of advertising companies is short and our own.

**Still open:** ARP spoofing was only tested with generated packets. The lab recordings between two machines, real DHCP, and the commands in Kali still have to be tried.
