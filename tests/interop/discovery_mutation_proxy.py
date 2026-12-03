"""Original bounded wire oracle; only the association is forwarded to upstream.

Catalog/schema replies below are authored fixtures, not upstream model hot reload.
The client must finish each observation before requesting the next VMD catalog.
"""
import select
import socket
import threading
from bisect import bisect_right


def field(tag, value):
    if len(value) > 127:
        raise ValueError("fixture exceeds its short-form BER bound")
    return bytes((tag, len(value))) + value


def fields(data):
    result = []
    while data:
        if len(data) < 2 or data[1] > 127 or len(data) < 2 + data[1]:
            raise ValueError("not the fixture's bounded definite BER")
        length = 2 + data[1]
        result.append((data[0], data[2:length]))
        data = data[length:]
    return result


def inner(data, tag):
    parts = fields(data)
    if len(parts) != 1 or parts[0][0] != tag:
        raise ValueError("unexpected fixture wrapper")
    return parts[0][1]


def packet(pdu):
    pdv = field(0x61, field(0x30, field(2, b"\x03") + field(0xa0, pdu)))
    body = bytes.fromhex("02f08001000100") + pdv
    return b"\x03\x00" + (len(body) + 4).to_bytes(2, "big") + body


INITIAL = {b"LD0": {b"v": b"\x83\x00"}, b"LD1": {b"n": b"\x85\x01\x20"}}
MODELS = (INITIAL,
          {b"LD0": {b"extra": b"\x83\x00", b"v": b"\x85\x01\x10"},
           b"LD2": {b"n": b"\x86\x01\x10"}},
          {b"LD2": {}}, {}, INITIAL)


def confirmed(frame, envelope=0xa0):
    if frame[4:11] != bytes.fromhex("02f08001000100"):
        return None
    pdv = fields(inner(inner(frame[11:], 0x61), 0x30))
    if len(pdv) != 2 or pdv[0] != (2, b"\x03") or pdv[1][0] != 0xa0:
        raise ValueError("unexpected MMS presentation fixture")
    requests = fields(pdv[1][1])
    if len(requests) != 1 or requests[0][0] != envelope:
        return None
    request = fields(requests[0][1])
    if len(request) != 2 or request[0][0] != 2:
        raise ValueError("unexpected confirmed envelope")
    return request


class DiscoveryOracle:
    def __init__(self, models=MODELS):
        self.models = models
        self.phase = 0
        self.invoke = 0
        self.requests = 0
        self.remaining = set()
        self.continuation = None
        self.catalog_shift_observed = False

    def reply(self, frame):
        request = confirmed(frame)
        if request is None:
            return None
        invoke = int.from_bytes(request[0][1], "big")
        if invoke <= self.invoke:
            raise ValueError("stale/duplicate invoke ID across observations")
        self.invoke = invoke
        self.requests += 1
        service, content = request[1]
        if service == 0xa1:
            query = fields(content)
            if len(query) not in (2, 3) or query[0][0] != 0xa0 or query[1][0] != 0xa1:
                raise ValueError("unexpected directory query")
            kind = inner(field(*query[0]), 0xa0)
            scope = fields(query[1][1])
            after = None if len(query) == 2 else query[2][1]
            if len(query) == 3 and query[2][0] != 0x82:
                raise ValueError("unexpected continuation tag")
            if len(scope) != 1:
                raise ValueError("unexpected scope")
            catalog = kind == b"\x80\x01\x09" and scope == [(0x80, b"")]
            if catalog and after is None:
                if self.remaining or self.continuation or self.phase == len(self.models):
                    raise ValueError("new observation before completing the original")
                self.phase += 1
                self.remaining = {(domain, name) for domain, rows in self.models[self.phase - 1].items() for name in rows}
                self.remaining.update((domain, None) for domain in self.models[self.phase - 1])
            if not self.phase:
                raise ValueError("missing initial domain observation")
            model = self.models[self.phase - 1]
            if catalog:
                names = list(model)
                owner = None
            elif kind == b"\x80\x01\x00" and scope[0][0] == 0x81:
                owner = scope[0][1]
                names = list(model[owner])
            else:
                raise ValueError("unsupported fixture directory")
            shifted_catalog = self.models is MODELS and self.phase == 2 and catalog
            if shifted_catalog:
                # The peer changes its catalog between pages. Later attribute
                # requests still refer to the names already observed by the client.
                names = [b"LD0", b"LD1"] if after is None else [b"LD2"]
            if after is None:
                if self.continuation:
                    raise ValueError("lost original page continuation")
                offset = 0
            else:
                if self.continuation != (owner, after):
                    raise ValueError("wrong page continuation")
                if shifted_catalog:
                    if after in names:
                        raise ValueError("fixture continuation name should have been removed")
                    self.catalog_shift_observed = True
                    offset = bisect_right(names, after)
                else:
                    offset = names.index(after) + 1
            page = names[offset:offset + 1]
            more = offset + len(page) < len(names)
            self.continuation = (owner, page[-1]) if more else None
            if not catalog and not more:
                self.remaining.remove((owner, None))
            body = field(0xa0, b"".join(field(0x1a, name) for name in page)) + field(0x81, bytes((255 if more else 0,)))
        elif service == 0xa6:
            if not self.phase or self.continuation:
                raise ValueError("attributes before directory completion")
            name = fields(inner(inner(content, 0xa0), 0xa1))
            if len(name) != 2 or any(tag != 0x1a for tag, _ in name):
                raise ValueError("unexpected domain variable")
            domain, item = (part[1] for part in name)
            if (domain, item) not in self.remaining or (domain, None) in self.remaining:
                raise ValueError("duplicate/unlisted attributes request")
            schema = self.models[self.phase - 1][domain][item]
            self.remaining.remove((domain, item))
            body = field(0x80, b"\x00") + field(0xa2, schema)
        else:
            raise ValueError("unsupported fixture service")
        return packet(field(0xa1, field(2, request[0][1]) + field(service, body)))

    def server_reply(self, frame):
        return frame

    def forward_request(self, frame):
        return frame


class FaultDiscoveryOracle(DiscoveryOracle):
    """Seven refused observations, then recovery with out-of-order independent Identify."""
    def __init__(self):
        triple = dict(INITIAL)
        triple[b"LD2"] = {b"extra": b"\x83\x00"}
        super().__init__((INITIAL, INITIAL, triple, INITIAL, INITIAL, INITIAL, INITIAL, INITIAL))
        self.faults = []
        self.identifies = 0
        self.held = None
        self.identify_invoke = None
        self.interleaved = False

    def reply(self, frame):
        request = confirmed(frame)
        if request is None:
            return None
        invoke = int.from_bytes(request[0][1], "big")
        service, content = request[1]
        if service == 0x82:
            if invoke <= self.invoke or self.identify_invoke is not None:
                raise ValueError("duplicate independent Identify")
            self.invoke = invoke
            self.identify_invoke = invoke
            self.identifies += 1
            return None  # The actual upstream peer answers Identify.
        if self.held is not None or self.identify_invoke is not None:
            raise ValueError("discovery advanced before independent Identify completion")
        # Only a new VMD catalog may follow an explicitly injected refusal.
        if self.faults and self.faults[-1] == self.phase:
            query = fields(content) if service == 0xa1 else []
            if query != [(0xa0, b"\x80\x01\x09"), (0xa1, b"\x80\x00")]:
                raise ValueError("request after refusal was not a fresh observation")
            self.remaining.clear()
            self.continuation = None
        reply = super().reply(frame)
        parts = confirmed(reply, 0xa1)
        body = parts[1][1]
        catalog = service == 0xa1 and fields(content)[0] == (0xa0, b"\x80\x01\x09")
        inject = (self.phase == 1 and catalog or
                  self.phase == 2 and catalog and self.continuation is None or
                  self.phase == 3 and catalog and self.continuation is None or
                  self.phase == 4 and catalog or
                  self.phase == 5 and service == 0xa6 or
                  self.phase == 6 and service == 0xa6 and not self.remaining or
                  self.phase == 7 and catalog)
        if inject:
            if self.phase <= 4:
                names = [b"LD0", b"LD0"] if self.phase == 1 else [] if self.phase == 4 else [b"LD0"]
                body = field(0xa0, b"".join(field(0x1a, name) for name in names))
                body += field(0x81, b"\xff" if self.phase in (3, 4) else b"\x00")
            elif self.phase <= 6:
                schema = b"\x85\x01\x00" if self.phase == 5 else b"\x83\x01\xff"
                body = field(0x80, b"\x00") + field(0xa2, schema)
            self.faults.append(self.phase)
            encoded_service = field(service, body)
            if self.phase == 7:
                encoded_service += encoded_service  # A confirmed reply must have one service.
            reply = packet(field(0xa1, field(2, request[0][1]) + encoded_service))
        if self.phase == 8 and catalog and self.continuation is not None and not self.interleaved:
            self.held = reply
            return b""  # Explicitly held; do not forward the intercepted request.
        return reply

    def server_reply(self, frame):
        response = confirmed(frame, 0xa1)
        if response is not None and response[1][0] == 0xa2:
            if int.from_bytes(response[0][1], "big") != self.identify_invoke:
                raise ValueError("wrong independent Identify correlation")
            self.identify_invoke = None
            if self.held is not None:
                # The just-completed Identify ID must not retire the outstanding catalog.
                reject = packet(field(0xa4, field(0x80, response[0][1]) + field(0x81, b"\x01")))
                frame += reject + self.held
                self.held = None
                self.interleaved = True
        return frame


class ChangingDiscoveryProxy:
    def __init__(self, peer_port, *, oracle=None):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(5)
        self.port = self.listener.getsockname()[1]
        self.peer_port = peer_port
        self.sockets = []
        self.stop = threading.Event()
        self.oracle = oracle if oracle is not None else DiscoveryOracle()
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, kind, value, traceback):
        self.stop.set()
        self.listener.close()
        for connection in self.sockets:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        self.thread.join(timeout=6)
        if self.thread.is_alive():
            raise RuntimeError("discovery proxy failed to stop")
        if self.error:
            if value is not None:
                value.add_note("changing-directory proxy failure: " + repr(self.error))
                return False
            raise RuntimeError("changing-directory proxy failed: " + str(self.error)) from self.error

    def run(self):
        try:
            client, _ = self.listener.accept()
            self.sockets.append(client)
            peer = socket.create_connection(("127.0.0.1", self.peer_port), timeout=5)
            self.sockets.append(peer)
            for stream in self.sockets:
                stream.settimeout(5)
            buffers = [bytearray(), bytearray()]
            while not self.stop.is_set():
                readable, _, _ = select.select(self.sockets, [], [], 0.1)
                for stream in readable:
                    direction = self.sockets.index(stream)
                    chunk = stream.recv(4096)
                    if not chunk:
                        return
                    buffer = buffers[direction]
                    buffer.extend(chunk)
                    if len(buffer) > 8192:
                        raise ValueError("fixture frame budget exceeded")
                    while len(buffer) >= 4:
                        length = int.from_bytes(buffer[2:4], "big")
                        if buffer[:2] != b"\x03\x00" or not 7 <= length <= 4096:
                            raise ValueError("invalid fixture TPKT frame")
                        if len(buffer) < length:
                            break
                        frame = bytes(buffer[:length])
                        del buffer[:length]
                        if direction == 0:
                            reply = self.oracle.reply(frame)
                            if reply is None:
                                peer.sendall(self.oracle.forward_request(frame))
                            elif reply:
                                client.sendall(reply)
                        else:
                            client.sendall(self.oracle.server_reply(frame))
        except Exception as error:
            if not self.stop.is_set():
                self.error = error
        finally:
            # Wake the consumer immediately on oracle failure instead of hiding the
            # cause behind its original long operation deadline.
            for stream in self.sockets:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
