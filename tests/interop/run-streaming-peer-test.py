"""Bounded Rust streaming destination against the pinned external file producer."""
from collections import deque
from pathlib import Path
import os
import socket
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[2]
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def main():
    upstream = ROOT / ".standards/upstream/libiec61850"
    revision = subprocess.check_output(
        ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if revision != "664aa00b447292afdf86330745df1b25328aa98f":
        raise RuntimeError("unexpected comparison peer revision")
    if subprocess.check_output(
            ["git", "-C", str(upstream), "status", "--porcelain"], text=True).strip():
        raise RuntimeError("comparison peer checkout has local changes")
    with tempfile.TemporaryDirectory(prefix="streaming-peer-", dir=ROOT / "target") as directory:
        store = Path(directory)
        for size in (0, 512, 65539):
            (store / f"source-{size}.bin").write_bytes(
                bytes(index % 251 for index in range(size)))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        peer = subprocess.Popen(
            [str(ROOT / "toolchains/interop/windows-x86_64-gnu/upstream_server.exe"),
             str(port), store.as_posix() + "/"], cwd=ROOT, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)
        ready = threading.Event()
        tail = deque(maxlen=40)

        def drain():
            for line in peer.stdout:
                tail.append(line.decode(errors="replace"))
                if line.startswith(b"LISTENING "):
                    ready.set()

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            if not ready.wait(5):
                raise RuntimeError("peer readiness timeout: " + "".join(tail))
            for mode in ("empty", "small", "large", "chunk-error", "publish-error", "cancel-pending",
                         "fs-small", "fs-large", "fs-capacity", "fs-publish-error", "fs-cancel",
                         "fs-cancel-publish", "fs-concurrent"):
                env = dict(os.environ, OPENIEC61850_FILE_PEER=f"127.0.0.1:{port}",
                           OPENIEC61850_FILE_MODE=mode,
                           OPENIEC61850_FILE_DESTINATION=str(store / f"destination-{mode}"))
                test = "pinned_upstream_streaming_filesystem" if mode.startswith("fs-") else "pinned_upstream_streaming_download"
                result = subprocess.run(
                    ["cargo", "test", "--locked", "-p", "openiec61850-server",
                     "--lib", test, "--", "--ignored"],
                    cwd=ROOT, env=env, capture_output=True, text=True, errors="replace",
                    timeout=180, creationflags=FLAGS)
                if result.returncode or "1 passed; 0 failed; 0 ignored" not in result.stdout:
                    raise AssertionError((mode, result.stdout[-6000:], result.stderr[-6000:],
                                          "".join(tail)))
                print(f"PASS pinned streaming download: {mode}", flush=True)
            for size in (0, 512, 65539):
                assert (store / f"source-{size}.bin").read_bytes() == bytes(
                    index % 251 for index in range(size))
        finally:
            if peer.poll() is None:
                try:
                    peer.stdin.write(b"\n")
                    peer.stdin.flush()
                    peer.wait(timeout=5)
                except (BrokenPipeError, subprocess.TimeoutExpired):
                    peer.kill()
                    peer.wait(timeout=5)
            reader.join(timeout=2)
            if reader.is_alive() or peer.returncode != 0:
                raise RuntimeError("peer did not close cleanly")


if __name__ == "__main__":
    main()
