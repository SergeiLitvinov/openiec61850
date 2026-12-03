"""Original bounded loopback TPKT gate; never imports either library implementation.

Valid requests are paused while a separate public upstream client changes the real RCB.
Only the explicit Reject profile changes one outgoing service tag; replies stay untouched.
"""
import select
import socket
import threading


def tlv(frame, offset, end):
    if offset+2 > end:
        raise ValueError("Truncated TLV")
    tag, length = frame[offset:offset+2]
    start = offset+2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 3 or start+count > end:
            raise ValueError("Unsupported TLV length")
        length = int.from_bytes(frame[start:start+count], "big")
        start += count
    if start+length > end:
        raise ValueError("Truncated TLV value")
    return tag, start, start+length


def service(frame):
    """Select the unique complete MMS ConfirmedRequest at the end of a bounded TPKT."""
    candidates = []
    for offset in range(7, len(frame)-4):
        if frame[offset] != 0xa0:
            continue
        try:
            _, body, end = tlv(frame, offset, len(frame))
            if end != len(frame):
                continue
            tag, invoke, after_invoke = tlv(frame, body, end)
            if tag != 2 or not 1 <= after_invoke-invoke <= 4:
                continue
            tag, content, after_service = tlv(frame, after_invoke, end)
            if after_service == end:
                candidates.append((after_invoke, tag, frame[content:after_service]))
        except ValueError:
            continue
    if len(candidates) > 1:
        raise ValueError("Ambiguous MMS request in gate")
    return candidates[0] if candidates else None


class RequestGate:
    def __init__(self, mode, mutate):
        self.mode, self.mutate = mode, mutate
        self.revisions = self.datasets = self.directories = self.hits = 0

    def apply(self, frame):
        selected = service(frame)
        if selected is None:
            return frame
        offset, tag, content = selected
        if tag == 0xa4 and b"$ConfRev" in content:
            self.revisions += 1
        if tag == 0xa4 and b"$DatSet" in content:
            self.datasets += 1
        if tag == 0xac:
            self.directories += 1
        trigger = (self.mode in (24, 26, 28, 29) and tag == 0xa4 and b"$ConfRev" in content and self.revisions == 3
                   or self.mode == 25 and tag == 0xa4 and b"$DatSet" in content and self.datasets == 2
                   or self.mode == 27 and tag == 0xac and self.directories == 1)
        if trigger:
            self.hits += 1
            if self.hits != 1:
                raise RuntimeError("Repeated gate mutation")
            if self.mode == 27:
                # Same BER length and invoke ID; unsupported confirmed service [30].
                return frame[:offset]+b"\xbe"+frame[offset+1:]
            self.mutate()
        return frame


class Framer:
    def __init__(self):
        self.pending = bytearray()

    def feed(self, data):
        self.pending.extend(data)
        frames = []
        while len(self.pending) >= 4:
            size = int.from_bytes(self.pending[2:4], "big")
            if self.pending[:2] != b"\x03\x00" or not 7 <= size <= 65535:
                raise ValueError("Invalid bounded TPKT")
            if len(self.pending) < size:
                break
            frames.append(bytes(self.pending[:size]))
            del self.pending[:size]
        if len(self.pending) > 65535:
            raise ValueError("Oversized partial TPKT")
        return frames


class LoopbackGate:
    def __init__(self, peer_port, mode, mutate):
        self.peer_port = peer_port
        self.gate = RequestGate(mode, mutate)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen(1)
        self.listener.settimeout(10)
        self.stopping = threading.Event()
        self.connections = []
        self.errors = []
        self.worker = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.worker.start()
        return self

    def run(self):
        try:
            client, _ = self.listener.accept()
            self.connections.append(client)
            peer = socket.create_connection(("127.0.0.1", self.peer_port), timeout=3)
            self.connections.append(peer)
            client.settimeout(2)
            peer.settimeout(2)
            framer = Framer()
            while not self.stopping.is_set():
                readable, _, _ = select.select((client, peer), (), (), 0.1)
                for stream in readable:
                    data = stream.recv(4096)
                    if not data:
                        if stream is client and framer.pending:
                            raise ValueError("Truncated outgoing TPKT")
                        return
                    if stream is client:
                        for frame in framer.feed(data):
                            peer.sendall(self.gate.apply(frame))
                    else:
                        client.sendall(data)
        except Exception as error:
            if not self.stopping.is_set():
                self.errors.append(error)
        finally:
            for stream in self.connections:
                stream.close()

    def __exit__(self, kind, value, traceback):
        self.worker.join(timeout=3)
        self.stopping.set()
        self.listener.close()
        for stream in self.connections:
            stream.close()
        self.worker.join(timeout=3)
        if kind is None:
            if self.worker.is_alive() or self.errors or self.gate.hits != 1:
                raise RuntimeError(f"Incomplete binding gate: hits={self.gate.hits}, errors={self.errors}")
