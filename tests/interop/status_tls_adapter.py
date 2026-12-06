"""Loopback test adapter for the hosted C listener. No production credentials."""
import ctypes as c
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import queue
import threading
import select
import shutil
import socket
import ssl
import subprocess
import sys
import time


def openssl_binary():
    openssl = shutil.which("openssl")
    if not openssl and os.name == "nt":
        openssl = Path(os.environ["ProgramFiles"]) / "Git/usr/bin/openssl.exe"
    return openssl


def credentials(directory, native=False, parallel=False, selective=False):
    openssl = openssl_binary()
    if native:
        def run(*args):
            subprocess.run([openssl, *args], cwd=directory, check=True, timeout=10,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        run("req", "-new", "-x509", "-nodes", "-days", "1", "-newkey", "rsa:2048",
            "-subj", "/CN=Test Root", "-keyout", "root.key", "-out", "root.crt",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        writers = [f"writer{i}" for i in range(1, 21 if parallel else 5)] if parallel or selective else []
        for role in ["server", "client", "observer", *writers]:
            name = "server" if role == "server" else "client"
            run("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=" + name,
                "-keyout", role + ".key", "-out", "leaf.csr")
            (Path(directory) / "leaf.ext").write_text(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                f"extendedKeyUsage={name}Auth\nsubjectAltName=DNS:{name}\n")
            run("x509", "-req", "-in", "leaf.csr", "-CA", "root.crt", "-CAkey", "root.key",
                "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", role + ".crt")
        (Path(directory) / "index").touch()
        (Path(directory) / "ca.cnf").write_text(
            "[ca]\ndefault_ca=local\n[local]\ndatabase=index\ncertificate=root.crt\n"
            "private_key=root.key\ndefault_md=sha256\ndefault_crl_days=1\n")
        run("ca", "-config", "ca.cnf", "-gencrl", "-out", "active.pem")
        (Path(directory) / "large").write_bytes(b"Z" * 8388608)
        if selective:
            for i in range(1, 5):
                (Path(directory) / f"input{i}").write_bytes(os.urandom(2 * 1024 * 1024))
            for i, last in ((1, 2), (4, 4)):
                run("ca", "-config", "ca.cnf", "-revoke", f"writer{i}.crt")
                run("ca", "-config", "ca.cnf", "-gencrl", "-out", f"select{last}.pem")
            (Path(directory) / "index").write_text("")  # Separate all-writer fixture.
        for i, role in enumerate(writers if parallel else [], 1):
            run("ca", "-config", "ca.cnf", "-revoke", role + ".crt")
            if i % 2 == 0:
                run("ca", "-config", "ca.cnf", "-gencrl", "-out", f"round{i}.pem")
        run("ca", "-config", "ca.cnf", "-revoke", "client.crt")
        run("ca", "-config", "ca.cnf", "-gencrl", "-out", "revoked.pem")
        run("verify", "-CAfile", "root.crt", "-CRLfile", "revoked.pem", "-crl_check", "observer.crt")
        (Path(directory) / "source").write_bytes(bytes(i % 256 for i in range(1301)))
    for role in (("unknown",) if native else ("server", "client")):
        subprocess.run([openssl, "req", "-new", "-x509", "-nodes", "-days", "1",
                        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-subj", "/CN=" + ("server" if role == "server" else "client"), "-addext", "subjectAltName=DNS:" + role,
                        "-keyout", role + ".key", "-out", role + ".crt"],
                       cwd=directory, check=True, timeout=10)


def context(role, directory):
    server = role == "server"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(directory / ("client.crt" if server else "server.crt"))
    ctx.load_cert_chain(directory / (role + ".crt"), directory / (role + ".key"))
    return ctx


def relay(listener, sock, ctx):
    with ctx.wrap_socket(sock, server_hostname="server") as secure:
        with listener.accept()[0] as peer:
            peer.settimeout(5)
            while True:
                ready = [secure] if secure.pending() else select.select([secure, peer], [], [], 5)[0]
                if not ready:
                    raise TimeoutError("TLS relay stalled")
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        secure.unwrap().close()
                        return
                    (peer if source is secure else secure).sendall(data)


class UploadCheckpoint:
    """Publish the test CRL only after the server consumed the first data block."""
    def __init__(self, directory):
        self.directory = directory
        self.buffer = bytearray()
        self.uploads = self.reads = 0
        self.publish = threading.Event()
        self.times = {}

    def mark(self, name):
        self.times.setdefault(name, time.perf_counter_ns())

    def report(self):
        stages = ("publish", "received", "active", "denied", "error_sent")
        stamps = [self.times[key] for key in stages]
        if stamps != sorted(stamps) or self.reads < 2:
            raise RuntimeError("Invalid CRL timeline")
        values = " ".join(f"{name}_ms={(t-stamps[0])/1e6:.3f}"
                          for name, t in zip(stages[1:], stamps[1:]))
        print(f"CRL TCP publish_ns={stamps[0]} denied_ns={stamps[3]} reads={self.reads} {values}", flush=True)

    def sent(self, data):
        from file_ack_proxy import confirmed_service, confirmed_pdu
        self.buffer.extend(data)
        while len(self.buffer) >= 4:
            length = int.from_bytes(self.buffer[2:4], "big")
            if length < 4:
                raise ValueError("invalid TPKT")
            if len(self.buffer) < length:
                return
            frame = bytes(self.buffer[:length])
            pdu = confirmed_pdu(frame)
            if self.publish.is_set() and pdu and pdu[0] == 0xa2:
                self.mark("error_sent")
            service = confirmed_service(frame)
            del self.buffer[:length]
            if not service or service[0] != 0xa0:
                continue
            if service[2] == 74:
                self.mark("close")
            if service[2] == 72:
                self.uploads += 1
            if service[2] == 73 and self.uploads == 2:
                self.reads += 1
                if self.reads == 2:
                    self.mark("publish")
                    self.publish.set()


class ShutdownAudit:
    """Test-only OpenSSL alert observer and bounded plaintext TPKT reassembly."""
    def __init__(self, mode):
        self.mode = mode
        self.buffers = {"read": bytearray(), "write": bytearray()}
        self.alerts = []
        self.conclude = []
        self.unclean = False

    def message(self, sock, direction, version, content_type, message_type, data):
        if content_type == 21:
            self.alerts.append((direction, data.hex()))

    def feed(self, direction, data):
        from file_ack_proxy import confirmed_pdu
        buf = self.buffers[direction]
        buf.extend(data)
        while len(buf) >= 4:
            length = int.from_bytes(buf[2:4], "big")
            if buf[:2] != bytes.fromhex("0300") or length < 7:
                raise ValueError("invalid TPKT")
            if len(buf) < length:
                break
            pdu = confirmed_pdu(buf[:length])
            if pdu and pdu[0] in (0x8b, 0x8c, 0xad):
                self.conclude.append((direction, pdu.hex()))
            del buf[:length]

    def verify(self):
        expected = [("read", "8b00"), ("write", "8c00")] if self.mode == "--concluded-peer" else []
        received = self.alerts.count(("read", "0100"))
        sent = self.alerts.count(("write", "0100"))
        print(f"TLS shutdown {self.mode} conclude={self.conclude} alerts={self.alerts} unwrap_error={self.unclean}", flush=True)
        if self.conclude != expected or any(self.buffers.values()):
            raise RuntimeError("Unexpected or incomplete MMS shutdown")
        if self.mode == "--upstream-peer" and (received != 1 or sent != 1 or self.unclean):
            raise RuntimeError("Missing mutual TLS shutdown")
        if self.mode == "--raw-peer" and received:
            raise RuntimeError("Raw close unexpectedly sent close_notify")


def serve(lib, args, stream=None, incoming=None, revoked=None, checkpoint=None, audit=None, raw_files=False):
    ptr = c.c_void_p
    io = c.CFUNCTYPE(c.c_ssize_t, ptr, ptr, c.c_size_t)
    shutdown = c.CFUNCTYPE(c.c_int32, ptr)
    drop = c.CFUNCTYPE(None, ptr)
    now = c.CFUNCTYPE(c.c_uint64, ptr)
    accept = c.CFUNCTYPE(c.c_int32, ptr, c.POINTER(ptr))
    retry = (ssl.SSLWantReadError, ssl.SSLWantWriteError)
    parallel = args[-1] in ("direct-parallel-files", "direct-select-files")
    streams = {}
    role = c.c_int(-1)
    if incoming is None:
        incoming = queue.Queue()
        incoming.put((0, stream))
    drops = []

    @io
    def read(_, dest, size):
        try:
            late = parallel and checkpoint.late and _ > 1
            if late and checkpoint.hold_close(_ - 2):
                return -1
            data = streams[_].recv(size)
            if audit:
                audit.feed('read', data)
            if late:
                checkpoint.sources[_ - 2].received(data)
            c.memmove(dest, data, len(data))
            return len(data)
        except retry:
            return -1
        except Exception:
            return -2

    @io
    def write(_, src, size):
        try:
            data = c.string_at(src, size)
            written = streams[_].send(data)
            if audit:
                audit.feed('write', data[:written])
            if parallel and _ > 1:
                checkpoint.sent_writer(_ - 1, data[:written])
            elif not parallel and checkpoint and _ == 1:
                checkpoint.sent(data[:written])
            return written
        except retry:
            return -1
        except Exception:
            return -2

    @shutdown
    def close(_):
        try:
            streams[_].unwrap()
            return 0
        except retry:
            return 1
        except Exception:
            return -1

    release = drop(lambda _: drops.append(str(_)))
    destroy = drop(lambda _: drops.append("listener"))
    clock = now(lambda _: time.monotonic_ns() // 1000000)
    @accept
    def take(_, out):
        try:
            identity, connected = incoming.get_nowait()
        except queue.Empty:
            return 0
        connected.setblocking(False)
        role.value = identity
        streams[identity + 1] = connected
        out[0] = identity + 1
        for i, callback in enumerate((read, write, close, release), 1):
            out[i] = c.cast(callback, ptr).value
        return 1

    argv = (c.c_char_p * 6)(b"server", *(arg.encode() for arg in args), None)
    listener = (ptr * 3)(None, c.cast(take, ptr), c.cast(destroy, ptr))
    timer = (ptr * 2)(None, c.cast(clock, ptr))
    def withdrawn():
        if parallel:
            return checkpoint.mask
        if not revoked.is_set():
            return 0
        checkpoint.mark("denied")
        return 1

    check = c.CFUNCTYPE(c.c_int)(withdrawn) if revoked is not None else None
    result = lib.status_server(5, argv, listener, timer, c.byref(role), check)
    expected = ["1", "2", "listener"] if check else ["1", "listener"]
    if parallel:
        expected = sorted([str(i) for i in range(1, len(checkpoint.writers)+2)] + ["listener"])
    if result or sorted(drops) != expected:
        raise RuntimeError((result, drops))
    for connected in streams.values():
        if connected.version() is not None:
            connected.settimeout(3)
            try:
                connected.unwrap()
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                if audit:
                    audit.unclean = True
                elif not raw_files:
                    raise
        connected.close()


def deliver(checkpoint, name="revoked.pem"):
    """Test publisher and subscriber use a dedicated IPv4 TCP connection."""
    payload = (checkpoint.directory / name).read_bytes()

    def publish(address):
        if not checkpoint.publish.wait(25):
            raise TimeoutError("No second reverse read")
        with socket.create_connection(address, timeout=5) as sender:
            sender.sendall(payload)

    with socket.socket() as endpoint, ThreadPoolExecutor(1) as pool:
        endpoint.bind(("127.0.0.1", 0))
        endpoint.listen(1)
        endpoint.settimeout(25)
        sender = pool.submit(publish, endpoint.getsockname())
        with endpoint.accept()[0] as receiver:
            receiver.settimeout(5)
            data = bytearray()
            while chunk := receiver.recv(4096):
                data.extend(chunk)
                if len(data) > 65536:
                    raise ValueError("Oversized test CRL")
            checkpoint.mark("received")
        sender.result()
    if data != payload:
        raise ValueError("CRL delivery mismatch")
    return data


def concurrent(listener, server, pins, directory, incoming, revoked, checkpoint):
    listener.settimeout(25)
    active = directory / "active.pem"
    server.load_verify_locations(active)
    server.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    for _ in range(2):
        raw = listener.accept()[0]
        raw.settimeout(5)
        secure = server.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False)
        identity = pins[secure.getpeercert(binary_form=True)]
        incoming.put((0 if identity == "client" else 1, secure))
    snapshot = directory / "validated.pem"
    snapshot.write_bytes(deliver(checkpoint))
    for role in ("observer", "client"):
        result = subprocess.run([openssl_binary(), "verify", "-CAfile", "root.crt",
                                 "-CRLfile", snapshot.name, "-crl_check", role + ".crt"],
                                cwd=directory, capture_output=True, timeout=3)
        if role == "observer":
            result.check_returncode()
        elif result.returncode != 2 or b"error 23 at 0 depth" not in result.stderr:
            raise RuntimeError("Expected verified leaf revocation")
    fresh = context("server", directory)
    fresh.load_verify_locations(directory / "root.crt")
    fresh.load_verify_locations(snapshot)
    fresh.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    print("Validated updated CRL", flush=True)
    checkpoint.mark("active")
    revoked.set()
    with listener.accept()[0] as raw:
        raw.settimeout(5)
        try:
            fresh.wrap_socket(raw, server_side=True).close()
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code != 23:
                raise
            (directory / "revocation-active").touch()
            return
        raise RuntimeError("Revoked certificate accepted")


class SourceReads:
    """Count reverse FileRead payload across TCP reads and COTP fragments."""
    def __init__(self):
        self.tcp = bytearray()
        self.fragments = bytearray()
        self.size = 0
        self.final = False

    def received(self, data):
        from file_ack_proxy import confirmed_pdu, confirmed_service, tlv
        self.tcp.extend(data)
        while len(self.tcp) >= 4:
            length = int.from_bytes(self.tcp[2:4], "big")
            if length < 7:
                raise ValueError("Short TPKT")
            if len(self.tcp) < length:
                return
            frame = self.tcp[:length]
            del self.tcp[:length]
            if frame[4:6] != bytes.fromhex("02 f0"):
                continue
            self.fragments.extend(frame[7:])
            if len(self.fragments) > 131072:
                raise ValueError("Oversized test PDU")
            if not frame[6] & 0x80:
                continue
            message = frame[:7] + self.fragments
            self.fragments.clear()
            service = confirmed_service(message)
            if not service or service[0] != 0xa1 or service[2] != 73:
                continue
            pdu = confirmed_pdu(message)
            _, _, start, _ = tlv(pdu, 0)
            _, _, _, invoke_end = tlv(pdu, start)
            _, _, body, end = tlv(pdu, invoke_end)
            tag, _, first, last = tlv(pdu, body)
            if self.final or tag != 0x80 or last > end:
                raise ValueError("Unexpected FileRead payload")
            self.size += last - first
            self.final = pdu[last:end] == bytes.fromhex("81 01 00")


class ParallelSeries:
    def __init__(self, directory, selective, late=False):
        self.late = late
        self.sources = [SourceReads() for _ in range(4)] if late else []
        self.directory = directory
        self.mask = 0
        self.selective = selective
        self.rounds = [UploadCheckpoint(directory) for _ in range(2 if selective else 10)]
        self.writers = [UploadCheckpoint(directory) for _ in range(2 * len(self.rounds))]
        for writer in self.writers:
            writer.uploads = 1  # No preliminary upload on these associations.

    def hold_close(self, index):
        target = 1 if index < 2 else 4
        return "close" in self.writers[index].times and not self.mask & (1 << target)

    def ready(self, index):
        if not self.late:
            return self.writers[index].publish.is_set()
        return ("close" in self.writers[index].times and self.sources[index].final
                and self.sources[index].size == 2097152)

    def sent_writer(self, identity, data):
        index = identity - 1
        self.writers[index].sent(data)
        pair = self.rounds[index // 2]
        if not pair.publish.is_set() and all(
                self.ready(i) for i in (index, index ^ 1)):
            pair.mark("publish")
            pair.publish.set()

    def accept(self, listener, incoming):
        directory = self.directory
        listener.settimeout(180 if self.selective else 20)
        snapshot = directory / "active.pem"
        for n, pair in enumerate(self.rounds):
            server = context("server", directory)
            server.load_verify_locations(directory / "root.crt")
            server.load_verify_locations(snapshot)
            server.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
            last = 2*n + 2
            for i in range(last-1 if n else 0, last+1):
                role = f"writer{i}" if i else "observer"
                expected = ssl.PEM_cert_to_DER_cert((directory / (role + ".crt")).read_text())
                raw = listener.accept()[0]
                raw.settimeout(5)
                secure = server.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False)
                if secure.getpeercert(binary_form=True) != expected:
                    secure.close()
                    raise RuntimeError("Unexpected peer certificate")
                incoming.put((i, secure))
            snapshot = directory / "series.pem"
            prefix = "select" if self.selective else "round"
            snapshot.write_bytes(deliver(pair, f"{prefix}{last}.pem"))
            ids = set(range(1, last+1))
            denied = ids & {1, 4} if self.selective else ids
            allowed = [f"writer{i}.crt" for i in sorted(ids - denied)]
            verify = [openssl_binary(), "verify", "-CAfile", "root.crt",
                      "-CRLfile", snapshot.name, "-crl_check"]
            subprocess.run(verify + ["observer.crt", *allowed], cwd=directory, check=True,
                           capture_output=True, timeout=5)
            result = subprocess.run(verify + [f"writer{i}.crt" for i in sorted(denied)],
                                    cwd=directory, capture_output=True, timeout=5)
            if result.returncode != 2 or result.stderr.count(b"error 23 at 0 depth") != len(denied):
                raise RuntimeError("Incomplete cumulative revocation")
            pair.mark("active")
            self.mask = sum(1 << i for i in denied)

    def report(self):
        for i, writer in enumerate(self.writers):
            pair = self.rounds[i // 2]
            if self.late:
                if not self.ready(i) or writer.times["close"] > pair.times["publish"]:
                    raise RuntimeError("Revocation preceded complete upload")
                print("FINAL", i+1, self.sources[i].size, flush=True)
            print("PAIR", i+1, pair.times["publish"], pair.times["active"], writer.reads, flush=True)


def main(library, directory, *args):
    raw_files = args[0] == "--file-peer"
    if raw_files:
        args = args[1:]
    audit = ShutdownAudit(args[0]) if args[0] in ("--concluded-peer", "--raw-peer", "--upstream-peer") else None
    if audit:
        args = args[1:]
    late = args[0] == "--late"
    if late:
        args = args[1:]
    directory = Path(directory)
    lib = c.CDLL(library, **({"winmode": 0} if os.name == "nt" else {}))
    client, server = (context(role, directory) for role in ("client", "server"))
    with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
        listener.bind(("127.0.0.1", int(args[0])))
        listener.listen(1)
        listener.settimeout(5)
        if args[-1].startswith("direct-"):
            if audit:
                server._msg_callback = audit.message
            server.load_verify_locations(directory / "root.crt")
            pins = {ssl.PEM_cert_to_DER_cert((directory / (role + ".crt")).read_text()): role
                    for role in ("client", "observer")}
            print("LISTENING mutual TLS", flush=True)
            if args[-1] in ("direct-parallel-files", "direct-select-files"):
                incoming = queue.Queue()
                series = ParallelSeries(directory, args[-1] == "direct-select-files", late)
                worker = pool.submit(series.accept, listener, incoming)
                worker.add_done_callback(lambda f: f.result())
                serve(lib, args, incoming=incoming, revoked=series, checkpoint=series)
                worker.result()
                series.report()
                return
            if args[-1] == "direct-shared-files":
                incoming, revoked = queue.Queue(), threading.Event()
                checkpoint = UploadCheckpoint(directory)
                worker = pool.submit(concurrent, listener, server, pins, directory, incoming, revoked, checkpoint)
                worker.add_done_callback(lambda f: f.result())
                serve(lib, args, incoming=incoming, revoked=revoked, checkpoint=checkpoint, raw_files=raw_files)
                worker.result()
                checkpoint.report()
                return
            with listener.accept()[0] as raw:
                raw.settimeout(5)
                try:
                    secure = server.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False)
                except ssl.SSLError as exc:
                    expected = {"direct-unknown-files": "CERTIFICATE_VERIFY_FAILED",
                                "direct-missing-files": "PEER_DID_NOT_RETURN_A_CERTIFICATE"}
                    if expected.get(args[-1]) != exc.reason:
                        raise
                    print("TLS refused", exc.reason, flush=True)
                    return
                with secure:
                    role = pins[secure.getpeercert(binary_form=True)]
                    serve(lib, (*args[:-1], "direct-" + role + "-files"), secure, audit=audit)
                    if audit:
                        audit.verify()
            return
        left, right = socket.socketpair()
        left.settimeout(5)
        right.settimeout(5)
        future = pool.submit(relay, listener, left, client)
        with server.wrap_socket(right, server_side=True, suppress_ragged_eofs=False) as secure:
            serve(lib, args, secure)
        future.result()


if __name__ == "__main__":
    main(*sys.argv[1:])
