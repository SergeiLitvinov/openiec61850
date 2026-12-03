"""Bounded loopback peer test: delay Conclude until a real upstream report is forwarded.
No payload is fabricated, changed or reordered within either TCP direction.
The pinned fixture must send each MMS report in one COTP DT; larger fixtures fail explicitly.
"""
from pathlib import Path
import json
import os
import select
import socket
import subprocess
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
BOUND = 1024 * 1024
CONCLUDE = bytes.fromhex("0300001602F0800100010061093007020103A0028B00")


def mms_tag(frame):
    if frame[4:7] != bytes.fromhex("02F080") or frame[7:11] != bytes.fromhex("01000100"):
        return None
    position = 11
    for expected in (0x61, 0x30, 0x02, 0xA0):
        if position + 2 > len(frame) or frame[position] != expected:
            return None
        length = frame[position + 1]
        position += 2
        if length & 0x80:
            count = length & 0x7F
            if count not in (1, 2) or position + count > len(frame):
                raise ValueError("unsupported fixture BER length")
            length = int.from_bytes(frame[position:position + count], "big")
            position += count
        if position + length > len(frame):
            raise ValueError("fixture MMS must fit in one COTP DT")
        if expected == 2:
            if frame[position:position + length] != b"\x03":
                return None
            position += length
    return frame[position] if position < len(frame) else None


class Output:
    def __init__(self, process, ready_prefix=None):
        self.data = bytearray()
        self.ready = threading.Event()
        self.overflow = threading.Event()
        def collect():
            for line in iter(lambda: process.stdout.readline(65536), b""):
                if len(self.data) + len(line) > BOUND:
                    self.overflow.set()
                    return
                self.data.extend(line)
                if ready_prefix and line.startswith(ready_prefix):
                    self.ready.set()
        self.thread = threading.Thread(target=collect, daemon=True)
        self.thread.start()


def start(executable, arguments):
    return subprocess.Popen([str(ROOT / executable), *arguments], cwd=ROOT,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)


def listener():
    result = socket.socket()
    result.bind(("127.0.0.1", 0))
    result.listen(1)
    result.settimeout(5)
    return result


def main():
    revision = subprocess.check_output(["git", "-C", str(ROOT / ".standards/upstream/libiec61850"), "rev-parse", "HEAD"], text=True).strip()
    if revision != "664aa00b447292afdf86330745df1b25328aa98f":
        raise RuntimeError("unexpected upstream checkout revision")
    evidence = ROOT / "target/peer-tests" / uuid.uuid4().hex
    evidence.mkdir(parents=True)
    reserved = listener()
    peer_port = reserved.getsockname()[1]
    reserved.close()
    accepting = listener()
    client_port = accepting.getsockname()[1]
    peer = client = None
    peer_log = client_log = None
    connections = []
    captures = [bytearray(), bytearray()]
    pending = [bytearray(), bytearray()]
    received = [bytearray(), bytearray()]
    frame_counts = [0, 0]
    held = None
    held_since = None
    report_frames = []
    gate_opened = False
    started = time.monotonic()
    record = {"result": "FAIL", "mode": "unmodified bytes; Conclude delayed until report",
              "upstream": "664aa00b447292afdf86330745df1b25328aa98f"}
    try:
        peer = start("toolchains/interop/windows-x86_64-gnu/upstream_server.exe", [str(peer_port)])
        peer_log = Output(peer, b"LISTENING ")
        if not peer_log.ready.wait(5):
            raise RuntimeError("upstream readiness timeout")
        client = start("target/debug/examples/mms_report_close.exe", [f"127.0.0.1:{client_port}"])
        client_log = Output(client)
        incoming, _ = accepting.accept()
        connections = [incoming]
        outgoing = socket.create_connection(("127.0.0.1", peer_port), timeout=5)
        connections = [incoming, outgoing]
        for connection in connections:
            connection.settimeout(0.5)
        ended = [False, False]
        while not all(ended):
            if time.monotonic() - started > 35:
                raise TimeoutError("relay exceeded 35 seconds")
            if held_since and not gate_opened and time.monotonic() - held_since > 5:
                raise TimeoutError("no upstream report within 5 seconds of Conclude")
            if peer_log.overflow.is_set() or client_log.overflow.is_set():
                raise RuntimeError("process output exceeds 1 MiB")
            readable, _, _ = select.select([c for i, c in enumerate(connections) if not ended[i]], [], [], 0.05)
            for source in readable:
                direction = connections.index(source)
                destination = connections[1 - direction]
                chunk = source.recv(8192)
                if not chunk:
                    if pending[direction] or (direction == 0 and held is not None):
                        raise RuntimeError("EOF with incomplete or gated frame")
                    destination.shutdown(socket.SHUT_WR)
                    ended[direction] = True
                    continue
                if len(received[direction]) + len(chunk) > BOUND:
                    raise RuntimeError("capture exceeds 1 MiB per direction")
                received[direction].extend(chunk)
                pending[direction].extend(chunk)
                while len(pending[direction]) >= 4:
                    if pending[direction][:2] != b"\x03\x00":
                        raise ValueError("invalid TPKT header")
                    size = int.from_bytes(pending[direction][2:4], "big")
                    if size < 7:
                        raise ValueError("invalid TPKT size")
                    if len(pending[direction]) < size:
                        break
                    frame = bytes(pending[direction][:size])
                    del pending[direction][:size]
                    frame_counts[direction] += 1
                    if direction == 0 and frame == CONCLUDE:
                        if held_since is not None:
                            raise RuntimeError("duplicate Conclude")
                        held, held_since = frame, time.monotonic()
                        print("GATE: hold original Conclude", flush=True)
                        continue
                    if direction == 0 and held is not None:
                        raise RuntimeError("client traffic overtook gated Conclude")
                    destination.sendall(frame)
                    captures[direction].extend(frame)
                    if direction == 1 and mms_tag(frame) == 0xA3:
                        report_frames.append(frame_counts[1])
                        if held is not None:
                            connections[1].sendall(held)
                            captures[0].extend(held)
                            held = None
                            gate_opened = True
                            print("GATE: upstream report forwarded, Conclude released", flush=True)
        client.wait(timeout=5)
        if client.returncode or not gate_opened:
            raise RuntimeError(f"client exit={client.returncode}; gate opened={gate_opened}")
        if received != captures:
            raise RuntimeError("relay bytes differ from received streams")
        record["result"] = "PASS"
    except Exception as error:
        record["error"] = str(error)
    finally:
        accepting.close()
        for connection in connections:
            connection.close()
        if client and client.poll() is None:
            client.kill()
            client.wait(timeout=5)
        if peer:
            if peer.poll() is None:
                try:
                    peer.stdin.write(b"\n")
                    peer.stdin.flush()
                    peer.wait(timeout=5)
                except (BrokenPipeError, subprocess.TimeoutExpired):
                    peer.kill()
                    peer.wait(timeout=5)
            if peer.returncode != 0:
                record["result"] = "FAIL"
        for name, log in (("client", client_log), ("peer", peer_log)):
            if log:
                log.thread.join(timeout=2)
                if log.thread.is_alive() or log.overflow.is_set():
                    record["result"] = "FAIL"
                    record["error"] = "incomplete or oversized process log"
                (evidence / f"{name}.txt").write_bytes(log.data)
                if name == "client":
                    print(log.data.decode("utf-8", errors="replace"))
        for direction, name in enumerate(("client-to-peer", "peer-to-client")):
            (evidence / f"{name}.bin").write_bytes(captures[direction])
            (evidence / f"{name}-received.bin").write_bytes(received[direction])
        record.update(client_exit=client.returncode if client else None,
            peer_exit=peer.returncode if peer else None, gate_opened=gate_opened,
            report_frames=report_frames, elapsed_ms=int((time.monotonic()-started)*1000))
        (evidence / "run.json").write_text(json.dumps(record, indent=2)+"\n", encoding="utf-8")
        print(json.dumps(record), flush=True)
        print(f"EVIDENCE {evidence}", flush=True)
    return 0 if record["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
