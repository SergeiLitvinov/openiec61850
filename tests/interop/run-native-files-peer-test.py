"""Public-header file lifecycle acceptance for caller/managed clients and a separate peer."""
import argparse
from collections import deque
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading

from file_ack_proxy import LostObtainReplyProxy

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
PROFILES = (("baseline", 0), ("baseline", 513), ("baseline", 65539),
            ("stream-cancel", 513), ("stream-restart", 4097), ("quota", 513), ("missing", 513), ("denied", 513),
            ("lost-ack", 513), ("cancel-after-close", 513), ("timeout-after-close", 513))


def execute(args, timeout=240):
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True,
                            errors="replace", timeout=timeout, creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, args)) + "\n" + result.stdout[-8000:] + result.stderr[-8000:])
    return result.stdout


def native_run(consumer, port, mode, size, proxy):
    args = [str(consumer), str(port), mode, str(size)]
    if mode not in ("cancel-after-close", "timeout-after-close"):
        return execute(args, timeout=55)
    process = subprocess.Popen(args, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, bufsize=1, creationflags=FLAGS)
    ready = threading.Event()
    output = deque(maxlen=100)

    def read():
        for line in process.stdout:
            output.append(line)
            if line.strip() == "SOURCE CLOSED":
                ready.set()

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        if not ready.wait(20) or not proxy.final_ack.wait(10):
            raise RuntimeError("Missing committed-source/final-ACK handshake\n" + "".join(output))
        process.stdin.write("\n")
        process.stdin.flush()
        if process.wait(timeout=10):
            raise RuntimeError("Native post-commit recovery failed\n" + "".join(output))
        reader.join(timeout=2)
        return "".join(output)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        reader.join(timeout=2)
        process.stdin.close()
        process.stdout.close()


def run(peer, consumer, owner, mode, size):
    with tempfile.TemporaryDirectory(prefix="native-files-", dir=ROOT / "target") as directory:
        store = Path(directory)
        for index in range(80):
            (store / f"item-{index:03}").write_bytes(bytes([index]))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        process = subprocess.Popen([str(peer), str(port), store.as_posix() + "/"], cwd=ROOT,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, bufsize=1, creationflags=FLAGS)
        ready = threading.Event()
        output = deque(maxlen=100)

        def read():
            for line in process.stdout:
                output.append(line)
                if line.strip() == f"LISTENING {port}":
                    ready.set()

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        try:
            if not ready.wait(10):
                raise RuntimeError("File peer readiness timeout\n" + "".join(output))
            loss = mode in ("lost-ack", "cancel-after-close", "timeout-after-close")
            gate = LostObtainReplyProxy(port, hold_open=mode != "lost-ack") if loss else nullcontext(None)
            with gate as proxy:
                observed = native_run(consumer, proxy.port if proxy else port, mode, size, proxy)
                if proxy and (not proxy.dropped or not proxy.final_ack.is_set()
                              or proxy.obtain_count != 1 or proxy.close_count != 1):
                    raise RuntimeError("Missing exact committed upload/lost ACK accounting")
            marker = f"NATIVE FILE PASS owner={owner} mode={mode} size={size} requests="
            if marker not in observed:
                raise RuntimeError("Missing native completion\n" + observed)
            if mode != "baseline" or not size:
                if (store / "uploaded").read_bytes() != bytes(i % 251 for i in range(size)):
                    raise RuntimeError("Original copied source differs from peer's committed file")
            elif (store / "uploaded").exists() or (store / "renamed").exists():
                raise RuntimeError("Successful Rename/Delete did not remove the original peer file")
            for index in range(80):
                if (store / f"item-{index:03}").read_bytes() != bytes([index]):
                    raise RuntimeError("Unrelated peer fixture changed")
            process.stdin.write("\n")
            process.stdin.flush()
            if process.wait(timeout=10):
                raise RuntimeError("File peer shutdown failed")
            reader.join(timeout=2)
            raw = "".join(output)
            counts = re.findall(r"FILE PEER directory=(\d+) open=(\d+) obtain=(\d+) delete=(\d+) rename=(\d+) complete=(\d+) denied=(\d+)", raw)
            if len(counts) != 1:
                raise RuntimeError("Missing independent public peer accounting\n" + raw)
            directory_count, opened, obtained, deleted, renamed, completed, denied = map(int, counts[0])
            expected_opened = (3 if size else 1) if mode == "baseline" else int(mode in ("stream-cancel", "missing", "denied"))
            if mode == "stream-restart":
                expected_opened = 2
            if ((opened, obtained, deleted, renamed, completed, denied)
                    != (expected_opened, 1, int(mode == "baseline"), 0, 1, int(mode == "denied"))):
                raise RuntimeError("Wrong peer stages/retry/commit\n" + raw)
            if ((mode == "baseline" and directory_count < 2)
                    or (mode != "baseline" and directory_count != int(mode == "quota"))):
                raise RuntimeError("Wrong peer directory paging\n" + raw)
            print(observed + raw, end="", flush=True)
        finally:
            if process.poll() is None:
                try:
                    process.stdin.write("\n")
                    process.stdin.flush()
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    process.kill()
                    process.wait(timeout=5)
            reader.join(timeout=2)
            process.stdin.close()
            process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", choices=("caller", "managed"))
    parser.add_argument("--profile", choices=tuple(f"{mode}-{size}" for mode, size in PROFILES))
    args = parser.parse_args()
    if os.name != "nt":
        raise RuntimeError("This supervisor requires Windows GNU")
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN or execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("File peer must use the clean selected pin")
    build = ROOT / "target/upstream-peer-build"
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong peer build source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    destination = ROOT / "target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / "upstream_native_files_server.exe"
    flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(flags + ["-I" + str(build / "config")] + ["-I" + str(source / p) for p in includes]
            + [str(ROOT / "tests/interop/upstream_native_files_server.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a"), "-lws2_32", "-lwinmm", "-o", str(peer)])
    library = ROOT / "target/debug/openiec61850_ffi.dll"
    for label, path in (("PEER " + PIN, peer), ("LIBRARY", library)):
        print(f"{label} SHA256 {hashlib.sha256(path.read_bytes()).hexdigest()}", flush=True)
    with tempfile.TemporaryDirectory(prefix="native-files-probe-", dir=ROOT / "target") as directory:
        store = Path(directory)
        (store / "empty-probe").write_bytes(b"")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            probe_port = reservation.getsockname()[1]
        probe = subprocess.run([str(peer), str(probe_port), store.as_posix() + "/", "--probe-empty"],
                               input="\n", cwd=ROOT, capture_output=True, text=True,
                               timeout=15, creationflags=FLAGS)
        marker = "PUBLIC EMPTY PROBE position_invalid=1 same_connection_delete_denied=1 after_close_delete=1"
        if probe.returncode or marker not in probe.stdout or (store / "empty-probe").exists():
            raise RuntimeError("Independent public-client empty-file probe failed\n" + probe.stdout + probe.stderr)
        print(marker, flush=True)
    os.environ["PATH"] = str(library.parent) + os.pathsep + os.environ.get("PATH", "")
    total = 0
    for owner in ((args.owner,) if args.owner else ("caller", "managed")):
        native = destination / f"native_file_{owner}.exe"
        execute(flags + (["-DOPENIEC_MANAGED_CLIENT"] if owner == "managed" else [])
                + ["-I" + str(ROOT / "crates/openiec61850-ffi/include"), str(ROOT / "tests/interop/native_file_client.c"),
                   str(library), "-lws2_32", "-o", str(native)])
        print(f"NATIVE {owner} SHA256 {hashlib.sha256(native.read_bytes()).hexdigest()}", flush=True)
        for mode, size in PROFILES:
            if args.profile and args.profile != f"{mode}-{size}":
                continue
            print(f"PROFILE {owner} {mode}-{size}", flush=True)
            run(peer, native, owner, mode, size)
            total += 1
    print(f"PASS {total} native file profiles", flush=True)


if __name__ == "__main__":
    main()
