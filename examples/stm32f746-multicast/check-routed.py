"""Verify the freshly booted routed-lab SRAM image on an isolated Windows Ethernet link."""
import argparse
import ctypes as c
from contextlib import ExitStack
from pathlib import Path
import socket
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "bindings/python"), str(ROOT / "tests/interop")]
from openiec61850 import Library
from openiec61850_r_session import (RSessionHeader, RSessionPayload, RSessionPolicy,
    RSessionReceiver, RSessionScope, RSessionSecurity, RSessionSender)
from r_session_managed_vectors import generate

INGRESS = "239.192.77.2"
EGRESS = "239.192.77.1"


class Capture:
    def __init__(self, device):
        self.api = c.CDLL(r"C:\Windows\System32\Npcap\wpcap.dll")
        ptr = c.c_void_p
        self.api.pcap_open_live.argtypes = [c.c_char_p, c.c_int, c.c_int, c.c_int, c.c_char_p]
        self.api.pcap_open_live.restype = ptr
        self.api.pcap_next_ex.argtypes = [ptr, c.POINTER(ptr), c.POINTER(ptr)]
        self.api.pcap_setnonblock.argtypes = [ptr, c.c_int, c.c_char_p]
        self.api.pcap_close.argtypes = [ptr]
        error = c.create_string_buffer(256)
        self.handle = self.api.pcap_open_live(device.encode(), 65535, 1, 100, error)
        if not self.handle:
            raise RuntimeError(error.value.decode(errors="replace"))
        if self.api.pcap_setnonblock(self.handle, 1, error):
            self.close()
            raise RuntimeError(error.value.decode(errors="replace"))

    def close(self):
        self.api.pcap_close(self.handle)

    def receive(self, board, port, timeout):
        deadline = time.monotonic() + timeout
        header, data = c.c_void_p(), c.c_void_p()
        endpoints = socket.inet_aton(board) + socket.inet_aton(EGRESS)
        ports = port.to_bytes(2, "big") * 2
        while time.monotonic() < deadline:
            result = self.api.pcap_next_ex(self.handle, c.byref(header), c.byref(data))
            if result == 0:
                time.sleep(.001)
                continue
            if result != 1:
                raise RuntimeError(f"Capture failed with result {result}")
            size = c.cast(header, c.POINTER(c.c_uint32))[2]  # Windows pcap_pkthdr.caplen.
            frame = c.string_at(data, size)
            if (len(frame) < 42 or frame[12:14] != b"\x08\0" or frame[23] != 17
                    or frame[26:34] != endpoints):
                continue
            udp = 14 + (frame[14] & 15) * 4
            if len(frame) < udp + 8 or frame[udp:udp+4] != ports:
                continue
            length = int.from_bytes(frame[udp+4:udp+6], "big")
            if not 8 <= length <= len(frame) - udp:
                raise RuntimeError("Incomplete captured UDP datagram")
            return frame[udp+8:udp+length]
        return None


def exchange(capture, library, fixtures, host, board, kind, name, app_id):
    port = 11999 + kind
    policy = RSessionPolicy(2, 0, 512, 1, 256)
    key = RSessionSecurity(7, b"\x46" * 16, signature=2)
    scope = RSessionScope(1, 7, 1)
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as foreign,
          RSessionSender(library, RSessionHeader(kind, 0, 7), key,
                         nonce_prefix=bytes(8), policy=policy) as sender,
          RSessionReceiver(library, kind, scope, key, policy=policy) as receiver):
        tx.bind((host, port + 100))
        foreign.bind((host, 0))
        for sock in (tx, foreign):
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host))
        for sequence in range(2):
            apdu = (fixtures / f"{name}-{sequence}.apdu").read_bytes()
            sender.prepare([RSessionPayload(kind, app_id, apdu)])
            packets = []
            if not sender.flush(lambda packet: packets.append(packet) is None):
                raise RuntimeError("Host sender did not prepare a datagram")
            packet = packets[0]
            if sequence == 0:
                foreign.sendto(packet, (INGRESS, port))
                if capture.receive(board, port, .15) is not None:
                    raise RuntimeError("Board echoed a packet from a foreign source port")
            tx.sendto(packet, (INGRESS, port))
            echo = capture.receive(board, port, 3)
            messages = []
            if echo is None or not receiver.receive(echo, scope=scope, consumer=lambda m: messages.append(m) is None):
                raise RuntimeError(f"Missing authenticated {name} multicast echo")
            if (messages[0].header.sequence != sequence or len(messages[0].payloads) != 1
                    or messages[0].payloads[0].app_id != app_id or messages[0].payloads[0].apdu != apdu):
                raise RuntimeError("Board echo changed the payload or sequence")
            if sequence == 0:
                for rejected in (packet, packet[:-1] + bytes([packet[-1] ^ 1])):
                    tx.sendto(rejected, (INGRESS, port))
                    if capture.receive(board, port, .15) is not None:
                        raise RuntimeError("Board echoed a replay or tampered packet")
    print(f"PASS {name}: multicast in/out, two authenticated echoes, foreign/replay/tamper refused")


def sustained(capture, library, fixtures, host, board, seconds):
    """Keep one replay/sequence lifetime per stream for the whole load window."""
    key = RSessionSecurity(7, b"\x46" * 16, signature=2)
    policy = RSessionPolicy(2, 0, 512, 1, 256)
    scope = RSessionScope(1, 7, 1)
    with ExitStack() as stack:
        streams = []
        for kind, name, app_id in ((1, "goose", 0x1000), (2, "sv", 0x4000)):
            port = 11999 + kind
            tx = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            tx.bind((host, port + 100))
            tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host))
            sender = stack.enter_context(RSessionSender(library, RSessionHeader(kind, 0, 7),
                key, nonce_prefix=bytes(8), policy=policy))
            receiver = stack.enter_context(RSessionReceiver(library, kind, scope, key, policy=policy))
            values = [(fixtures / f"{name}-{i}.apdu").read_bytes() for i in range(2)]
            streams.append((kind, app_id, port, tx, sender, receiver, values))
        started = time.monotonic()
        deadline = started + seconds
        sequence = 0
        print("ROUTED LOAD READY", flush=True)
        while time.monotonic() < deadline:
            turn = time.monotonic()
            for kind, app_id, port, tx, sender, receiver, values in streams:
                apdu = values[sequence % 2]
                sender.prepare([RSessionPayload(kind, app_id, apdu)])
                if not sender.flush(lambda packet: tx.sendto(packet, (INGRESS, port)) == len(packet)):
                    raise RuntimeError("Routed load datagram was not sent")
                echo = capture.receive(board, port, .5)
                def consume(message):
                    return (message.header.sequence == sequence and len(message.payloads) == 1
                            and message.payloads[0].app_id == app_id and message.payloads[0].apdu == apdu)
                if echo is None or not receiver.receive(echo, scope=scope, consumer=consume):
                    raise RuntimeError(f"Routed load lost stream {kind} sequence {sequence}")
            sequence += 1
            time.sleep(max(0, min(deadline, turn + .1) - time.monotonic()))
        if sequence < seconds * 9:
            raise RuntimeError("Routed workload fell below nine complete pairs per second")
        print(f"ROUTED LOAD seconds={seconds} pairs={sequence} PASS", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("host")
    parser.add_argument("board")
    parser.add_argument("--seconds", type=int, metavar="2..1810",
                        help="continuous load without opening a separate RTT connection")
    parser.add_argument("--library", type=Path, default=ROOT / "target/debug/openiec61850_ffi.dll")
    args = parser.parse_args()
    if args.seconds is not None and not 2 <= args.seconds <= 1810:
        parser.error("--seconds must be between 2 and 1810")
    fixtures = ROOT / "target/stm32f746-routed-vectors"
    generate(args.library.resolve(), fixtures)
    library = Library(str(args.library.resolve()))
    capture = Capture(args.device)
    try:
        if args.seconds:
            sustained(capture, library, fixtures, args.host, args.board, args.seconds)
            return
        with socket.create_connection(("127.0.0.1", 9090), timeout=3) as rtt:
            for kind, name, app_id in ((1, "goose", 0x1000), (2, "sv", 0x4000)):
                exchange(capture, library, fixtures, args.host, args.board, kind, name, app_id)
            deadline = time.monotonic() + 5
            trace = b""
            while time.monotonic() < deadline:
                chunk = rtt.recv(8192)
                if not chunk:
                    break
                trace = (trace + chunk)[-8192:]
                if b"ROUTED goose=2/2/2 sv=2/2/2" in trace:
                    print("PASS board accepted/sent/refused=2/2/2 per protocol")
                    return
            raise RuntimeError("Missing board counters: " + trace.decode(errors="replace")[-1200:])
    finally:
        capture.close()


if __name__ == "__main__":
    main()
