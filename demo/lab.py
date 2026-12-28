#!/usr/bin/env python3
"""Invented traffic for testing Plaintext: files, HTTPS with keys, printer, lamp and a phone call.

Only for your own virtual machines in an isolated network. Everything in it is made up.
  on the server:  python3 lab.py server
  on the client:  python3 lab.py client 10.0.0.2
The client writes the sent files, their SHA-256 and the TLS keys (lab.keylog) into the folder "lab-out".
For the call a WAV file can be given (mono, 16 bit, 8000 Hz):  python3 lab.py client 10.0.0.2 phrase.wav
"""
import hashlib
import http.client
import math
import pathlib
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import wave
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTTP, HTTPS, PRINTER, MQTT, SIP, VOICE = 8080, 8443, 9100, 1883, 5060, 4000


def picture():
    """A small PNG with a colour gradient."""
    def part(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    rows = b''.join(b'\0' + bytes(value for x in range(120) for value in (x * 2, y * 2, 160)) for y in range(120))
    return b'\x89PNG\r\n\x1a\n' + part(b'IHDR', struct.pack('>IIBBBBB', 120, 120, 8, 2, 0, 0, 0)) + part(b'IDAT', zlib.compress(rows)) + part(b'IEND', b'')


def document():
    """The smallest PDF with one line of text."""
    text = b'BT /F1 24 Tf 60 700 Td (Invented lab document) Tj ET'
    objects = [b'<</Type/Catalog/Pages 2 0 R>>', b'<</Type/Pages/Kids[3 0 R]/Count 1>>',
               b'<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>',
               b'<</Length %d>>stream\n%s\nendstream' % (len(text), text), b'<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>']
    data, places = b'%PDF-1.4\n', []
    for number, content in enumerate(objects, 1):
        places.append(len(data))
        data += b'%d 0 obj%s endobj\n' % (number, content)
    start = len(data)
    data += b'xref\n0 6\n0000000000 65535 f \n' + b''.join(b'%010d 00000 n \n' % place for place in places)
    return data + b'trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n' % start


# ---------- server ----------
class Web(BaseHTTPRequestHandler):
    def answer(self, kind, data):
        self.send_response(200)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.answer('image/png', picture()) if self.path == '/picture.png' else self.answer('text/plain', b'Hello from the lab\n')

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.answer('text/plain', b'Thank you, this is an invented secret\n')


class Swallow(socketserver.BaseRequestHandler):
    """Takes everything. MQTT clients wait for one answer."""
    def handle(self):
        first = True
        while self.request.recv(65536):
            if first and self.server.server_address[1] == MQTT:
                self.request.sendall(bytes([0x20, 2, 0, 0]))
            first = False


def sip(first, own, other, command, body=''):
    return (f'{first}\r\nVia: SIP/2.0/UDP {own}:{SIP}\r\nCall-ID: lab-call\r\nFrom: "Ada" <sip:ada@lab.test>;tag=1\r\n'
            f'To: "Bob" <sip:bob@lab.test>\r\nCSeq: 1 {command}\r\nContent-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}').encode()


def sdp(own, port):
    return f'v=0\r\no=- 1 1 IN IP4 {own}\r\ns=-\r\nc=IN IP4 {own}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n'


def phone():
    line = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    line.bind(('', SIP))
    voice = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    voice.bind(('', VOICE + 2))  # open, so the voice is not refused
    while True:
        data, sender = line.recvfrom(4096)
        own = local_address(sender[0])
        command = data.split(b' ')[0].decode()
        line.sendto(sip('SIP/2.0 200 OK', own, sender[0], command, sdp(own, VOICE + 2) if command == 'INVITE' else ''), sender)


def serve():
    with tempfile.TemporaryDirectory() as folder:
        key, cert = f'{folder}/key.pem', f'{folder}/cert.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-keyout', key, '-out', cert,
                        '-subj', '/CN=lab.test', '-addext', 'subjectAltName=DNS:lab.test'], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
    secure = ThreadingHTTPServer(('', HTTPS), Web)
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    servers = [ThreadingHTTPServer(('', HTTP), Web), secure] + [socketserver.ThreadingTCPServer(('', port), Swallow) for port in (PRINTER, MQTT)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print('Ready. Stop with Ctrl+C.', flush=True)
    phone()


# ---------- client ----------
def local_address(other):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
        line.connect((other, 9))
        return line.getsockname()[0]


def mu_law(value):
    sign = 0x80 if value < 0 else 0
    size = min(abs(value), 32635) + 132
    step = size.bit_length() - 8
    return ~(sign | step << 4 | (size >> (step + 3) & 15)) & 255


def sound(path):
    if path:
        with wave.open(path) as file:
            if (file.getnchannels(), file.getsampwidth(), file.getframerate()) != (1, 2, 8000):
                sys.exit('The WAV file must be mono, 16 bit, 8000 Hz.')
            return struct.unpack(f'<{file.getnframes()}h', file.readframes(file.getnframes()))
    notes = [440, 554, 659, 880]  # without a phrase, four notes
    return [int(9000 * math.sin(2 * math.pi * notes[i // 4000] * i / 8000)) for i in range(16000)]


def text(value):
    return struct.pack('>H', len(value)) + value.encode()


def mqtt(first, body):
    return bytes([first, len(body)]) + body


def ask(server, phrase):
    out = pathlib.Path('lab-out')
    out.mkdir(exist_ok=True)
    files = {'picture.png': picture(), 'document.pdf': document()}
    for name, data in files.items():
        (out / name).write_bytes(data)
        print(hashlib.sha256(data).hexdigest(), name)

    web = http.client.HTTPConnection(server, HTTP, timeout=10)
    web.request('GET', '/picture.png')
    assert web.getresponse().read() == files['picture.png']
    form = 'user=demo&password=not-a-real-password'
    kind = {'Content-Type': 'application/x-www-form-urlencoded'}
    web.request('POST', '/login', form, kind)
    web.getresponse().read()
    web.close()

    context = ssl._create_unverified_context()  # the certificate of the lab is home-made
    context.keylog_filename = str(out / 'lab.keylog')
    safe = http.client.HTTPSConnection(server, HTTPS, timeout=10, context=context)
    safe.request('POST', '/secret', form, kind)
    safe.getresponse().read()
    safe.close()

    with socket.create_connection((server, PRINTER), 10) as printer:
        printer.sendall(b'\x1b%-12345X@PJL JOB\r\n@PJL ENTER LANGUAGE=PDF\r\n' + files['document.pdf'] + b'\x1b%-12345X')
    with socket.create_connection((server, MQTT), 10) as lamp:
        lamp.sendall(mqtt(0x10, text('MQTT') + bytes([4, 0xc2, 0, 60]) + text('lamp-app') + text('demo') + text('not-a-real-password')))
        lamp.recv(4)
        for value in ('ON', 'OFF'):
            lamp.sendall(mqtt(0x30, text('home/lamp/set') + value.encode()))
            time.sleep(0.3)

    own = local_address(server)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as voice:
        line.settimeout(10)
        voice.bind(('', VOICE))
        line.sendto(sip('INVITE sip:bob@lab.test SIP/2.0', own, server, 'INVITE', sdp(own, VOICE)), (server, SIP))
        line.recv(4096)
        coded = bytes(mu_law(value) for value in sound(phrase))
        start = time.monotonic()
        for i in range(0, len(coded) - 159, 160):
            voice.sendto(struct.pack('>BBHII', 0x80, 0, i // 160 & 0xffff, i, 7) + coded[i:i + 160], (server, VOICE + 2))
            time.sleep(max(0, start + (i + 160) / 8000 - time.monotonic()))
        line.sendto(sip('BYE sip:bob@lab.test SIP/2.0', own, server, 'BYE'), (server, SIP))
        line.recv(4096)
    print('Done. The files and keys are in lab-out.')


if __name__ == '__main__':
    if sys.argv[1:2] == ['server']:
        try:
            serve()
        except KeyboardInterrupt:
            pass
    elif sys.argv[1:2] == ['client'] and len(sys.argv) in (3, 4):
        ask(sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None)
    else:
        sys.exit(__doc__)
