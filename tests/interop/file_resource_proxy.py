"""Bounded transparent TPKT observer; optional explicit CR-only TPDU offer for peer probes."""
import select
import socket
from file_ack_proxy import LostObtainReplyProxy, confirmed_service


def tpdu_offer(frame, exponent=None):
    """Inspect or replace only one C0 parameter in a complete CR/CC; never change lengths."""
    if frame[5] & 0xF0 not in (0xD0, 0xE0):
        raise ValueError("expected COTP handshake")
    end = 5 + frame[4]
    if end != len(frame) or end < 11:
        raise ValueError("bad COTP handshake extent")
    position, found = 11, None
    result = bytearray(frame)
    while position < end:
        if position + 2 > end:
            raise ValueError("short COTP parameter")
        tag, size = frame[position:position+2]
        position += 2
        if position + size > end:
            raise ValueError("COTP parameter extent")
        if tag == 0xC0:
            if size != 1 or found is not None:
                raise ValueError("bad/duplicate TPDU offer")
            found = frame[position]
            if exponent is not None:
                if exponent not in range(7, 12):
                    raise ValueError("invalid class-0 TPDU size")
                result[position] = exponent
        position += size
    if found is None:
        raise ValueError("explicit TPDU offer required")
    return bytes(result), found


class FileResourceProxy(LostObtainReplyProxy):
    def __init__(self, port, exponent, rewrite=False):
        super().__init__(port)
        self.exponent, self.rewrite = exponent, rewrite
        self.offers = []
        self.messages = []

    def __exit__(self, kind, value, traceback):
        super().__exit__(kind, value, traceback)
        if self.error is not None:
            raise RuntimeError("resource observer failed: "+repr(self.error)) from value

    def run(self):
        try:
            client, _ = self.listener.accept()
            self.sockets.append(client)
            self.sockets.append(socket.create_connection(("127.0.0.1", self.peer_port), timeout=5))
            for stream in self.sockets:
                stream.settimeout(5)
            active = list(self.sockets)
            pending = [bytearray(), bytearray()]
            tsdu = [bytearray(), bytearray()]
            packets = [[], []]
            while not self.stop.is_set():
                readable, _, _ = select.select(active, [], [], .1)
                for stream in readable:
                    direction = self.sockets.index(stream)
                    chunk = stream.recv(4096)
                    if not chunk:
                        if pending[direction] or tsdu[direction]:
                            raise ValueError("truncated framed stream")
                        active.remove(stream)
                        try:
                            self.sockets[1-direction].shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        if not active:
                            return
                        continue
                    pending[direction].extend(chunk)
                    while len(pending[direction]) >= 4:
                        buf = pending[direction]
                        size = int.from_bytes(buf[2:4], "big")
                        if buf[:2] != b"\x03\x00" or not 7 <= size <= 65535:
                            raise ValueError("bad TPKT")
                        if len(buf) < size:
                            break
                        frame = bytes(buf[:size]); del buf[:size]
                        if frame[5] & 0xF0 in (0xD0, 0xE0):
                            frame, original = tpdu_offer(frame, self.exponent if direction == 0 and self.rewrite else None)
                            if len(self.offers)>=2:
                                raise ValueError("handshake observer quota")
                            self.offers.append((direction, original))
                            if (direction == 1 or not self.rewrite) and original != self.exponent:
                                raise AssertionError("unexpected TPDU offer/confirmation")
                        elif frame[4:6] == b"\x02\xf0":
                            if size-4 > 1 << self.exponent:
                                raise ValueError(f"direction {direction} TPDU {size-4} exceeds confirmed {1<<self.exponent}")
                            packets[direction].append(size)
                            tsdu[direction].extend(frame[7:])
                            if len(tsdu[direction]) > 65528 or len(packets[direction])>1024:
                                raise ValueError("TSDU observer quota")
                            if frame[6] & 128:
                                payload = bytes(tsdu[direction])
                                synthetic = b"\x03\x00"+(len(payload)+7).to_bytes(2,"big")+b"\x02\xf0\x80"+payload
                                service = confirmed_service(synthetic)
                                if service:
                                    if len(self.messages)>=64:
                                        raise ValueError("message observer quota")
                                    self.messages.append((direction, service, len(payload), tuple(packets[direction])))
                                tsdu[direction].clear(); packets[direction].clear()
                        else:
                            raise ValueError("unexpected COTP packet")
                        self.sockets[1-direction].sendall(frame)
        except Exception as error:
            if not self.stop.is_set():
                self.error = error
