"""Announces an invented device in the four ways that devices use at home.

Real devices do this on their own. Here it is done by hand, so the recording holds only
invented names. Run it only inside the isolated virtual network, see names.sh.
"""
import socket
import struct
import sys
import time

NAME = "demo-tv"
MODEL = "ExampleTV5,1"
NETBIOS_NAME = "DEMO-OFFICE"


def dns_name(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"


def record(name, kind, data, klass=1):
    return dns_name(name) + struct.pack("!HHIH", kind, klass, 120, len(data)) + data


def mdns(address):
    text = f"model={MODEL}".encode()
    return struct.pack("!6H", 0, 0x8400, 0, 2, 0, 0) + \
        record(f"{NAME}.local", 1, socket.inet_aton(address), 0x8001) + \
        record(f"{NAME}._device-info._tcp.local", 16, bytes([len(text)]) + text, 0x8001)


def llmnr(address):
    question = dns_name(NAME) + struct.pack("!HH", 1, 1)
    return struct.pack("!6H", 7, 0x8000, 1, 1, 0, 0) + question + record(NAME, 1, socket.inet_aton(address))


def netbios(address):
    padded = NETBIOS_NAME.ljust(15).encode() + b"\0"
    letters = bytes(65 + half for byte in padded for half in (byte >> 4, byte & 15))
    question = b"\x20" + letters + b"\0" + struct.pack("!HH", 32, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIHH", 32, 1, 60, 6, 0) + socket.inet_aton(address)
    return struct.pack("!6H", 9, 0x2910, 1, 0, 0, 1) + question + answer


def ssdp():
    return (
        "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\n"
        "NTS: ssdp:alive\r\nUSN: uuid:00000000-0000-0000-0000-000000000001::upnp:rootdevice\r\n"
        "SERVER: Linux/6.0 UPnP/1.0 ExampleTV/2\r\n\r\n"
    ).encode()


def send(address, port, target, data):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
        sock.bind((address, port))
        sock.sendto(data, (target, port))
    time.sleep(1)


if __name__ == "__main__":
    own, other = sys.argv[1:3]
    send(own, 5353, "224.0.0.251", mdns(own))
    send(own, 5355, other, llmnr(own))
    send(own, 137, "10.0.0.255", netbios(own))
    send(own, 1900, "239.255.255.250", ssdp())
    print("Sent mDNS, LLMNR, NetBIOS and SSDP.")
