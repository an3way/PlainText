# Plaintext

Open a recording of network traffic and see it as a live 3D map, with security problems explained in plain words.

**[Open the site](https://an3way.github.io/PlainText/)** and press **Demo**.

![The demo: a sign-in to a site without HTTPS, and the password that anyone on the network could read](docs/demo.gif)

## Why I made it

For practice, and because I enjoy digging through network traffic: taking it apart, following how systems work and how they exchange information. I am fascinated by the moments when something out of the ordinary happens, because it can be noticed and fixed. Seeing it on a map makes that much easier.

## What it finds

| Finding | How | When it can be wrong |
| --- | --- | --- |
| Password in plain text | HTTP forms, HTTP Basic, FTP, POP3, Telnet, MQTT | A form field can have an unexpected name |
| Site without HTTPS | A page arrived over HTTP | The page may hold nothing private |
| Port scan | One device tries 15 or more ports of another within 10 seconds, and most are closed | Normal network tools do the same |
| Unusual DNS | 10 or more long, random-looking names under one domain | Content networks and antivirus programs do this too |
| ARP spoofing | Two network cards claim the same address | A router was replaced, or an address moved to another device |
| Regular contact | 5 or more connections at nearly equal intervals | Update checks look the same |
| Large upload | A device sent 5 MB or more, and at least 5 times what it received | A backup does this too |
| Weak protection | TLS 1.0 and 1.1, certificates outside their dates, Telnet, FTP, SMBv1 | The clock of the recording computer was wrong |

Every finding shows its proof, says how sure it is, and gives a `tshark` command that finds the same packets. Passwords stay hidden until you press "Show".

## Names

- **Sites:** the name from the HTTP request, from the start of the TLS or QUIC connection, or from a TLS 1.2 certificate, otherwise from DNS. The map says which one it was.
- **Devices in the local network:** the name they give themselves in DHCP, mDNS, LLMNR, NetBIOS or a UPnP description. The most reliable source wins, and the map says which one it was. A device can also give a false name.
- **Network cards:** the maker, from the start of the MAC address. Phones often use random addresses, and then the maker is unknown.

## Look closer

- **Data:** requests, answers, form fields and files, with type, size and SHA-256. Files can be saved, and pictures shown. "Follow stream" shows a whole conversation, and a decoder opens Base64, hex, URL encoding and JWT.
- **Your own HTTPS:** with the key file of your browser (`SSLKEYLOGFILE`), the site opens your TLS 1.2 and 1.3 connections with AES-GCM, including HTTP/2. Without the keys they stay closed. The keys stay in the memory of the tab.
- **Conversations, protocols and a filter** such as `host:mugglow.test proto:http`.
- **Your network:** what each device gives away without anybody reading a message. Names can be hidden for a screenshot.
- **Comparison** with an earlier recording: new devices, sites and open ports.
- **Printer, smart home and calls:** documents sent to a printer, MQTT messages, and phone calls without encryption.
- **Report** as a Markdown file, without the passwords we found.

## The story

The panel can also tell the recording as a story: up to 12 short events in order of time, such as "This computer signed in to mugglow.test without encryption". A click moves the map and the timeline to that moment, and every event links to its packets.

Each event says how sure it is:

- **Sure:** the packets show it directly.
- **Likely:** at least two different signs point to it. For example, connections every 60 seconds that also have the same size.
- **Guess:** only one sign points to it.

The story speaks about the computer, not about a person, because packets do not show who acted. What was inside encrypted traffic is never stated as a fact.

## Your file stays in your browser

Recordings can hold passwords and private addresses, so nothing is uploaded:

- The file is read by JavaScript on your own computer. There is no server that could receive it.
- A Content Security Policy tells the browser to block connections to any other site.
- Three.js and the fonts are stored in this project, so no other server is contacted.

Packets can come from an attacker, so the parser checks every length before using it, and text from packets is never inserted as HTML.

## How it works

1. `js/worker.js` runs in the background, so a big file does not freeze the page.
2. `js/parse/` reads the file, decodes the packets and groups them into connections.
3. `js/detect/` looks for problems, with one file for each kind.
4. `js/data/` collects messages, files and calls. `js/decrypt/` opens TLS with your keys. `js/analyst/` writes commands, conversations and the report.
5. `js/map.js` chooses what the map shows, and `js/story.js` turns the traffic into events. `js/scene.js` draws the map, `js/ui.js` draws the panels and the timeline, and `js/tables.js` the lists.

It is plain JavaScript without a framework or a build step.

## Run it yourself

```
git clone https://github.com/an3way/PlainText.git
cd PlainText
python -m http.server
```

Then open http://localhost:8000. The tests need Node.js: `node --test`.

## The demo recording

It was made in two virtual machines on an isolated network. One runs an invented coffee shop without HTTPS (`demo/coffee.py`), and the other signs in, scans it and sends random DNS lookups (`demo/record.sh`). The password is invented. `demo/names.sh` is a second script for the lab: it joins the network like a new device and announces invented names. `demo/lab.py` makes invented files, HTTPS with keys, a print job, lamp messages and a call.

## What it cannot do

- Break encryption. Without your own keys it stays closed. For HTTPS it shows the site name, if visible, and how much data moved.
- Open Wi-Fi recordings made in monitor mode, or files over 300 MB.
- Open QUIC content or ChaCha20 connections, even with keys, or files packed with Brotli.
- Show every device in a very busy recording. The smallest ones are put into one group.
- Find slow port scans, or any problem that is not in the table above. "Nothing suspicious found" does not prove that everything is safe.

## AI and me

I led this project, and Claude Code, an AI assistant, wrote the code and most of the text under my direction.

- **Direction:** the idea, the rules for security and privacy, and the order of the stages are mine. Nothing was published without my approval.
- **Lab work:** I set up the network between the two virtual machines and recorded the traffic.
- **Understanding:** I questioned the parts I did not know, down to single commands, and summed up the main ideas of the first seven stages in my own words. Stages 8 to 17 were built in one go, and I am still working through them.

The first real recording exposed a mistake in the port scan detector that the tests had missed. The [stage records](DEVLOG.md) tell that story and how the rest was built.

Only record and scan networks and devices that are your own.

## Licenses

Three.js uses the MIT License, and the Geist fonts use the SIL Open Font License. Their texts are in `vendor/`.

The list of network card makers comes from the public listing of the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/). It is shortened by `tools/update-makers.mjs`, and the date is in `vendor/ieee/makers.txt`.
