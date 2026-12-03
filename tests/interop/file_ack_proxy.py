"""Bounded loopback fault injection for ObtainFile acknowledgements and Cancel.

Complete TPKT frames are forwarded unchanged. No capture or persistent evidence is written.
ObtainFile, source Close and final ACK must each occupy a complete COTP DT frame.
"""
import select
import socket
import subprocess
import sys
import threading

OBTAIN_FILE = 46
FILE_READ = 73
FILE_CLOSE = 74
FILE_OPEN = 72


def invoke_bytes(invoke):
    encoded = invoke.to_bytes(5, "big").lstrip(b"\0") or b"\0"
    if encoded[0] & 128:
        encoded = b"\0" + encoded
    return encoded


def mms_frame(mms):
    pdv = b"\x02\x01\x03" + bytes((0xA0, len(mms))) + mms
    presentation = bytes((0x61, len(pdv) + 2, 0x30, len(pdv))) + pdv
    body = bytes.fromhex("02F08001000100") + presentation
    return b"\x03\x00" + (len(body) + 4).to_bytes(2, "big") + body


def cancel_frame(invoke):
    encoded = invoke_bytes(invoke)
    return mms_frame(bytes((0x85, len(encoded))) + encoded)


def reject_frame(invoke):
    encoded = invoke_bytes(invoke)
    fields = bytes((0x80, len(encoded))) + encoded + b"\x81\x01\x01"
    return mms_frame(bytes((0xA4, len(fields))) + fields)


def tlv(data, position):
    if position >= len(data):
        raise ValueError("missing BER identifier")
    identifier = data[position]
    position += 1
    tag = identifier & 31
    if tag == 31:
        tag = 0
        for _ in range(5):
            value = data[position]
            position += 1
            tag = (tag << 7) | (value & 127)
            if value < 128:
                break
        else:
            raise ValueError("oversized BER identifier")
    length = data[position]
    position += 1
    if length & 128:
        count = length & 127
        if not 1 <= count <= 4 or position + count > len(data):
            raise ValueError("invalid BER length")
        length = int.from_bytes(data[position:position + count], "big")
        position += count
    end = position + length
    if end > len(data):
        raise ValueError("truncated BER value")
    return identifier, tag, position, end


def confirmed_pdu(frame):
    if frame[4:11] != bytes.fromhex("02F08001000100"):
        return None
    data = frame[11:]
    for expected in (0x61, 0x30):
        identifier, _, start, end = tlv(data, 0)
        if identifier != expected or end != len(data):
            return None
        data = data[start:end]
    identifier, _, start, end = tlv(data, 0)
    if identifier != 2 or data[start:end] != b"\x03":
        return None
    identifier, _, start, finish = tlv(data, end)
    if identifier != 0xA0 or finish != len(data):
        return None
    return data[start:finish]


def confirmed_service(frame):
    data = confirmed_pdu(frame)
    if data is None:
        return None
    identifier, _, start, end = tlv(data, 0)
    if identifier not in (0xA0, 0xA1) or end != len(data):
        return None
    pdu = identifier
    data = data[start:end]
    identifier, _, start, end = tlv(data, 0)
    if identifier != 2 or not 1 <= end - start <= 5:
        return None
    invoke = int.from_bytes(data[start:end], "big")
    identifier, service, _, finish = tlv(data, end)
    if identifier & 0xC0 != 0x80 or finish != len(data):
        return None
    return pdu, invoke, service


class LostObtainReplyProxy:
    def __init__(self, peer_port, *, hold_open=False, pass_final_ack=False, cancel_reads=None,
                 disconnect_on_read=None, reject_read_request=None):
        if hold_open and pass_final_ack:
            raise ValueError("Cannot both hold and pass the final ACK")
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(5)
        self.port = self.listener.getsockname()[1]
        self.peer_port = peer_port
        self.sockets = []
        self.stop = threading.Event()
        self.dropped = False
        self.hold_open = hold_open
        self.pass_final_ack = pass_final_ack
        self.cancel_reads = cancel_reads
        self.disconnect_on_read = disconnect_on_read
        self.reject_read_request = reject_read_request
        self.reject_sent = False
        self.cancel_sent = False
        self.read_requests = 0
        self.cancel_ack = False
        self.cancel_close_invoke = None
        self.source_closed = False
        self.read_reply_sizes = []
        self.final_ack = threading.Event()
        self.release_ack = threading.Event()
        self.forwarded_ack = threading.Event()
        self.obtain_count = 0
        self.close_count = 0
        self.invoke = None
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def forward_final_ack(self):
        if not self.hold_open or not self.final_ack.is_set():
            raise RuntimeError("No final ACK is held")
        self.release_ack.set()
        if not self.forwarded_ack.wait(2):
            raise RuntimeError("Fault proxy did not forward the held ACK")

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
            raise RuntimeError("fault proxy did not stop")
        if kind is None and self.error is not None:
            raise self.error

    def run(self):
        try:
            client, _ = self.listener.accept()
            self.sockets.append(client)
            peer = socket.create_connection(("127.0.0.1", self.peer_port), timeout=5)
            self.sockets.append(peer)
            for connection in self.sockets:
                connection.settimeout(5)
            buffers = [bytearray(), bytearray()]
            held_ack = None
            readers = self.sockets.copy()
            while readers and not self.stop.is_set():
                if held_ack is not None and self.release_ack.is_set():
                    client.sendall(held_ack)
                    held_ack = None
                    self.forwarded_ack.set()
                readable, _, _ = select.select(readers, [], [], 0.1)
                for connection in readable:
                    direction = self.sockets.index(connection)
                    try:
                        chunk = connection.recv(4096)
                    except ConnectionResetError:
                        if direction == 0 and self.forwarded_ack.is_set():
                            # A terminal client may close with the final ACK still unread.
                            return
                        raise
                    if not chunk:
                        if not self.pass_final_ack:
                            return
                        readers.remove(connection)
                        self.sockets[1 - direction].shutdown(socket.SHUT_WR)
                        continue
                    buffer = buffers[direction]
                    buffer.extend(chunk)
                    if len(buffer) > 65535 + 4096:
                        raise ValueError("fault proxy frame budget exceeded")
                    while len(buffer) >= 4:
                        length = int.from_bytes(buffer[2:4], "big")
                        if buffer[:2] != b"\x03\x00" or not 7 <= length <= 65535:
                            raise ValueError("invalid TPKT frame")
                        if len(buffer) < length:
                            break
                        frame = bytes(buffer[:length])
                        del buffer[:length]
                        service = confirmed_service(frame)
                        if direction == 0 and service and service[0] == 0xA0 and service[2] == OBTAIN_FILE:
                            self.obtain_count += 1
                            self.invoke = service[1]
                        if self.pass_final_ack and direction == 0 and service and service[0] == 0xA1 and service[2] == FILE_READ:
                            self.read_reply_sizes.append(len(confirmed_pdu(frame)))
                        if direction == 1 and service and service[0] == 0xA0 and service[2] == FILE_CLOSE:
                            self.close_count += 1
                        if (self.disconnect_on_read is not None and direction == 1
                                and service and service[0] == 0xA0 and service[2] == FILE_READ):
                            self.read_requests += 1
                            if self.read_requests == self.disconnect_on_read:
                                if self.obtain_count != 1 or self.close_count != 0:
                                    raise AssertionError("unexpected lifecycle before disconnect")
                                for stream in self.sockets:
                                    stream.shutdown(socket.SHUT_RDWR)
                                self.dropped = True
                                return
                        if self.cancel_reads is not None:
                            if self.cancel_turn(direction, service, frame):
                                continue
                        if (self.reject_read_request is not None and direction == 1
                                and service and service[0] == 0xA0 and service[2] == FILE_READ):
                            self.read_requests += 1
                            if self.read_requests == self.reject_read_request:
                                self.sockets[1].sendall(reject_frame(service[1]))
                                self.reject_sent = True
                                continue
                        if (self.reject_read_request is None and direction == 1
                                and service == (0xA1, self.invoke, OBTAIN_FILE)):
                            if self.obtain_count != 1 or self.close_count != 1:
                                raise AssertionError("unexpected upload lifecycle before final ACK")
                            if self.pass_final_ack:
                                self.sockets[0].sendall(frame)
                                self.final_ack.set()
                                self.forwarded_ack.set()
                                continue
                            self.dropped = True
                            if self.hold_open:
                                held_ack = frame
                                self.final_ack.set()
                                continue
                            self.final_ack.set()
                            for stream in self.sockets:
                                stream.shutdown(socket.SHUT_RDWR)
                            return
                        self.sockets[1 - direction].sendall(frame)
        except Exception as error:
            if not self.stop.is_set():
                self.error = error

    def cancel_turn(self, direction, service, frame):
        if direction == 0 and service and service[0] == 0xA1:
            if service[2] == FILE_OPEN and self.cancel_reads == 0:
                if self.obtain_count != 1:
                    raise AssertionError("Cancel requires one original ObtainFile")
                # Put Cancel ahead of the selected in-flight source reply.
                self.sockets[1].sendall(cancel_frame(self.invoke))
                self.cancel_sent = True
            elif service[2] == FILE_CLOSE:
                if service[1] != self.cancel_close_invoke or self.source_closed:
                    raise AssertionError("unexpected source Close reply")
                self.source_closed = True
        if direction == 1:
            pdu = confirmed_pdu(frame)
            if pdu and pdu[0] == 0x86:
                identifier, _, start, end = tlv(pdu, 0)
                if identifier != 0x86 or end != len(pdu) or (
                        int.from_bytes(pdu[start:end], "big") != self.invoke):
                    raise AssertionError("wrong Cancel acknowledgement")
                if self.cancel_ack:
                    raise AssertionError("repeated Cancel acknowledgement")
                self.cancel_ack = True
                # The public upstream API did not originate this injected Cancel.
                return True
            if pdu and pdu[0] in (0xA1, 0xA2):
                raise AssertionError("unexpected original completion after Cancel")
            if service and service[2] == FILE_READ:
                if self.cancel_sent:
                    raise AssertionError("new read after Cancel")
                self.read_requests += 1
                if self.read_requests == self.cancel_reads:
                    if self.obtain_count != 1:
                        raise AssertionError("Cancel requires one original ObtainFile")
                    # The server already awaits this read. Inject before forwarding it.
                    self.sockets[1].sendall(cancel_frame(self.invoke))
                    self.cancel_sent = True
            if service and service[2] == FILE_CLOSE:
                if not self.cancel_ack or self.cancel_close_invoke is not None:
                    raise AssertionError("expected one source Close after Cancel acknowledgement")
                self.cancel_close_invoke = service[1]
        return False


if __name__ == "__main__":
    peer_port, executable, fault, root, source = sys.argv[1:]
    if fault == "reject":
        with LostObtainReplyProxy(int(peer_port), reject_read_request=2) as proxy:
            subprocess.run([executable, str(proxy.port), root, source, "retry"],
                           check=True, timeout=10)
            if not (proxy.reject_sent and proxy.read_requests > 2
                    and proxy.obtain_count == proxy.close_count == 2):
                raise AssertionError("expected one rejected transfer and one successful retry")
        sys.exit(0)
    if fault == "disconnect":
        with LostObtainReplyProxy(int(peer_port), disconnect_on_read=2) as proxy:
            subprocess.run([executable, str(proxy.port), root, source, "disconnected"],
                           check=True, timeout=5)
            if not proxy.dropped or proxy.read_requests != 2:
                raise AssertionError("expected disconnect on second reverse FileRead")
        sys.exit(0)
    cancel_reads = int(fault)
    with LostObtainReplyProxy(int(peer_port), cancel_reads=int(cancel_reads)) as proxy:
        subprocess.run([executable, str(proxy.port), root, source, "cancelled"],
                       check=True, timeout=5)
        if not (proxy.cancel_ack and proxy.source_closed and proxy.close_count == 1):
            raise AssertionError(
                f"Cancel sent={proxy.cancel_sent} ack={proxy.cancel_ack} "
                f"reads={proxy.read_requests} close={proxy.close_count}/{proxy.source_closed}"
            )
        if proxy.read_requests != int(cancel_reads):
            raise AssertionError("wrong reverse Read boundary for Cancel")
