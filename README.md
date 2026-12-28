# Plaintext

A network traffic analyser that runs entirely in the browser. Open a `.pcap` or `.pcapng` recording, see it as a live 3D map, and get its security problems explained in plain words.

**[Open the site](https://an3way.github.io/PlainText/)** and press **Demo**.

![The demo: a sign-in to a site without HTTPS, and the password that anyone on the network could read](docs/demo.gif)

## Why I made it

I enjoy taking network traffic apart to see how systems exchange information, and I like the moments when something out of the ordinary shows up, because it can be noticed and fixed. Tools such as Wireshark show everything, which is hard for a beginner to read. Plaintext shows what matters first, and the packets behind it.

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

## Features

- **Names instead of addresses.** Sites are named from HTTP, TLS, QUIC, certificates or DNS, and local devices from DHCP, mDNS, LLMNR, NetBIOS or UPnP. The map always says where a name came from.
- **The story of a recording.** Up to 12 events in order of time, each marked *Sure*, *Likely* or *Guess* and linked to its packets.
- **Transferred data.** Requests, form fields and files with type, size and SHA-256, a "Follow stream" view, and a decoder for Base64, hex, URL encoding and JWT.
- **Decryption with your own keys.** With the key file of your browser (`SSLKEYLOGFILE`), TLS 1.2 and 1.3 connections that use AES-GCM can be read, including HTTP/2.
- **Analyst tools.** Conversations, protocol shares, a packet filter such as `host:mugglow.test proto:http`, a comparison of two recordings, and a Markdown report without the passwords that were found.
- **Network profile.** What each device reveals without anybody reading a message.
- **Other protocols.** Print jobs, MQTT messages from smart home devices, and unencrypted phone calls.

## Privacy and security

Recordings can hold passwords and private addresses, and they can be made by an attacker. The design follows from that:

- **Nothing is uploaded.** JavaScript reads the file on your own computer. Keys stay in the memory of the tab.
- **Connections to other sites are blocked** by a Content Security Policy. Three.js and the fonts are part of the project.
- **The file is not trusted.** Every length is checked before use, and text from packets is never inserted as HTML.
- **Secrets are hidden** until you press "Show".

## How it works

| Part | Job |
| --- | --- |
| `js/worker.js` | Runs the analysis in the background, so a large file does not freeze the page |
| `js/parse/` | Reads the file, decodes packets, groups them into connections |
| `js/detect/` | One detector for each kind of problem |
| `js/data/`, `js/decrypt/` | Transferred data and files, TLS decryption with your keys |
| `js/analyst/` | Commands, conversations, filter, report |
| `js/map.js`, `js/story.js` | Decide what the map and the story show |
| `js/scene.js`, `js/ui.js`, `js/tables.js` | Draw the map, the panels and the lists |

Plain JavaScript modules, without a framework or a build step.

## Testing

146 automated tests cover dangerous traffic, normal traffic that must raise no alarm, and damaged files. Results were also compared with `tshark`, `ffmpeg` and the published examples of RFC 8448 (TLS 1.3) and RFC 9001 (QUIC). The [development log](DEVLOG.md) lists what was checked, what went wrong and what is still to be tested.

## Run it yourself

```
git clone https://github.com/an3way/PlainText.git
cd PlainText
python -m http.server
```

Open http://localhost:8000. Run the tests with Node.js: `node --test`.

## The lab

The demo was recorded between two virtual machines on an isolated network. One runs an invented coffee shop without HTTPS (`demo/coffee.py`). The other signs in, scans it and sends random DNS lookups (`demo/record.sh`). The login is invented. `demo/names.sh` and `demo/lab.py` create traffic for the other features.

Only record and scan networks and devices that are your own, or that you have permission to test.

## Limitations

- Encrypted content stays closed without your own keys. ChaCha20 connections, QUIC content and Brotli files are not supported.
- Wi-Fi recordings in monitor mode and files over 300 MB cannot be opened.
- Slow port scans are not detected, and in busy recordings the smallest devices share one group on the map.
- "Nothing suspicious found" does not prove that a network is safe.

## How it was made

I designed and led this project. The idea, the security and privacy rules and the order of work are mine. I built the lab, made the demo recordings, checked the results at each step and approved every release. The code was written by Claude Code, an AI assistant, under my direction.

## Licenses

Three.js uses the MIT License, and the Archivo and Geist fonts use the SIL Open Font License. Their texts are in `vendor/`. The list of network card makers comes from the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/) and is shortened by `tools/update-makers.mjs`.
