# Plaintext

[![Tests](https://github.com/an3way/PlainText/actions/workflows/test.yml/badge.svg)](https://github.com/an3way/PlainText/actions/workflows/test.yml)

A network traffic analyser that runs entirely in the browser. Open a `.pcap` or `.pcapng` recording, see it as a live 3D map, and get its security problems explained in plain words.

**[Open the site](https://an3way.github.io/PlainText/)** and choose **Take the tour**. It takes about a minute.

![The demo: a password sent without encryption, a scan of 100 ports, and unusual DNS lookups](docs/demo.gif)

## Why I made it

I enjoy taking network traffic apart to see how systems exchange information, and I like the moments when something out of the ordinary shows up, because it can be noticed and fixed. Wireshark shows everything, which is hard for a beginner to read. Plaintext shows what matters first, and the packets behind it.

## What it finds

| Finding | Detected by | Possible false alarm |
| --- | --- | --- |
| Password in plain text | HTTP forms, HTTP Basic, FTP, POP3, Telnet, MQTT | A form field with a misleading name |
| Site without HTTPS | A page delivered over HTTP | A page with nothing private on it |
| Port scan | 15 or more ports of one device tried within 10 seconds, most of them closed | Network inventory tools |
| Unusual DNS | 10 or more long, random-looking names under one domain | Content networks, antivirus programs |
| ARP spoofing | Two network cards claiming the same address | A replaced or second router |
| Beaconing | 5 or more connections at nearly equal intervals | Update checks |
| Large upload | 5 MB or more sent, and at least 5 times what was received | Backups |
| Weak protection | TLS 1.0 and 1.1, certificates outside their dates, Telnet, FTP, SMBv1 | A wrong clock on the recording computer |

Every finding shows its evidence and how certain it is. Most also include a `tshark` command, so the result can be confirmed independently.

It can also follow a conversation, list transferred files with their SHA-256, compare two recordings, decrypt your own TLS traffic with a key file, and save a report without the passwords it found.

## Security by design

A recording can hold passwords, and it can be made by an attacker.

- **Nothing is uploaded.** JavaScript reads the file on your own computer, and a Content Security Policy blocks connections to other sites.
- **The file is not trusted.** Every length is checked before use, and text from packets is never inserted as HTML.
- **Secrets stay hidden** until you press "Show".

## Case study: the scan that lasted 82.5 seconds

**Problem.** In my first lab recording, the port scan was reported as lasting 82.5 seconds. It really took about 0.1.

**Cause.** The detector counted a normal visit to the same server, 82 seconds earlier, as the start of the scan. The generated test traffic never contained a visit and a scan between the same two machines, so no test noticed.

**Fix.** A new test failed first, which proved that it catches the bug. Then the detector was corrected. The next recording showed a second case, a sign-in just after the scan, which got its own test and fix.

**Lesson.** Generated test data only contains the situations somebody thought of. Real recordings contain the others.

## How it was tested

151 automated tests cover dangerous traffic, normal traffic that must raise no alarm, and damaged files. They run on every change. Results were also compared with independent sources:

| What | Compared with | Result |
| --- | --- | --- |
| TLS 1.3 and QUIC decryption | Examples in RFC 8448 and RFC 9001 | Match |
| Decrypted HTTPS, including HTTP/2 | `tshark` with the same keys | Same text |
| TCP conversations | `tshark` | Same connections and packets |
| Transferred files | SHA-256 of the originals | Same |

Most of these recordings were generated. Passwords, missing HTTPS, port scans and unusual DNS were also tested on recordings between two virtual machines. The other detectors still need that lab test.

## The lab

The demo was recorded between two Kali Linux virtual machines on an isolated network. One runs an invented coffee shop without HTTPS (`demo/coffee.py`). The other signs in with an invented password, scans it and sends random DNS lookups (`demo/record.sh`).

Only record and scan networks and devices that are your own, or that you have permission to test.

## How it works

Plain JavaScript modules, without a framework or a build step.

| Part | Job |
| --- | --- |
| `js/parse/` | Reads the file, decodes packets, groups them into connections |
| `js/detect/` | One detector for each kind of problem |
| `js/decrypt/`, `js/data/` | TLS decryption with your keys, transferred data and files |
| `js/analyst/` | Commands, conversations, filter, report |
| `js/worker.js` | Runs the analysis in the background, so a large file does not freeze the page |
| `js/scene.js`, `js/ui.js` | The 3D map and the panels |
| `demo/`, `tools/`, `test/` | The lab, helper scripts with the Blender models, the tests |

To run it on your computer:

```
git clone https://github.com/an3way/PlainText.git
cd PlainText
python -m http.server
```

Open http://localhost:8000. Run the tests with Node.js: `node --test`.

## Limitations

- Encrypted content stays closed without your own keys. ChaCha20 connections, QUIC content and Brotli files are not supported.
- Wi-Fi recordings in monitor mode and files over 300 MB cannot be opened.
- Slow port scans are not detected.
- "Nothing suspicious found" does not prove that a network is safe.

## How it was made

I designed and led this project. The idea, the security and privacy rules and the order of work are mine. I built the lab, made the demo recordings, checked the results at each step and approved every release. The code was written by Claude Code, an AI assistant, under my direction.

## Licenses

Three.js uses the MIT License, and the Archivo and Geist fonts use the SIL Open Font License. Their texts are in `vendor/`. The list of network card makers comes from the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/).
