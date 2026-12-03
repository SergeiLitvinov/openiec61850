"""Real file transfer against the pinned public-API peer, using disposable filestores."""
from pathlib import Path
from collections import deque
import argparse
import hashlib
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
from file_ack_proxy import LostObtainReplyProxy
from native_upload_peer import upload as native_upload

ROOT = Path(__file__).resolve().parents[2]
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
APPLICATION = TARGET / "debug/examples" / ("ied_application" + EXE)


def build_peer(name, extra_sources=(), extra_includes=()):
    source = ROOT / ".standards/upstream/libiec61850"
    build = ROOT / ("target/upstream-peer-build" if WINDOWS else "target/upstream-peer-build-linux")
    git = ["git"]
    if not WINDOWS and source.as_posix().startswith("/mnt/c/"):
        git.extend(["-c", "core.filemode=false", "-c", "core.autocrlf=true"])
    if subprocess.check_output([*git, "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (
            build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong independent comparison build")
    subprocess.run(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"],
                   cwd=ROOT, check=True, timeout=180, creationflags=FLAGS)
    peer = TARGET / "interop" / (name + EXE)
    peer.parent.mkdir(parents=True, exist_ok=True)
    includes = ("hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging")
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
        + ["-I" + str(source / item) for item in (*includes, *extra_includes)]
        + [str(ROOT / f"tests/interop/{name}.c")]
        + [str(source / item) for item in extra_sources]
        + [str(build / "src/libiec61850.a"),
           str(build / "hal/libhal.a")] + (["-lws2_32", "-lwinmm"] if WINDOWS else ["-pthread", "-lpcap"]) + ["-o", str(peer)],
        cwd=ROOT, check=True, timeout=60, creationflags=FLAGS,
    )
    print(f"PEER {name} SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    return peer


def caller_destination():
    peer = build_peer("upstream_obtain_client")
    with tempfile.TemporaryDirectory(prefix="obtain-source-", dir=ROOT / "target") as directory:
        root = Path(directory)
        cases = (
            ("empty.bin", 0, "refused"),
            ("data.bin", 1541, "committed"),
            ("large.bin", 65539, "committed"),
            ("refused.bin", 3, "committed-on-retry"),
            ("expired.bin", 3, "refused"),
            ("cancelled.bin", 3, "refused"),
            ("cancelled-read.bin", 1541, "refused"),
            ("disconnected.bin", 1541, "refused"),
            ("chunk-limit.bin", 1541, "refused"),
            ("workspace-limit.bin", 1541, "refused"),
            ("rejected-read.bin", 1541, "committed-on-retry"),
            ("source-name-that-exceeds-a-sixty-four-byte-reverse-open-pdu-budget.bin", 3, "refused"),
        )
        for name, size, _ in cases:
            offset = 17 if name == "disconnected.bin" else 0
            (root / name).write_bytes(bytes((index + offset) % 251 for index in range(size)))
        result = subprocess.run(
            ["cargo", "test", "--locked", "-p", "openiec61850-mms", "--all-features",
             "--test", "borrowed_runner", "pinned_upstream_caller_obtain_file",
             "--", "--ignored", "--nocapture"],
            cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=180, creationflags=FLAGS,
            env=dict(os.environ, OPENIEC61850_OBTAIN_PEER=str(peer),
                     OPENIEC61850_OBTAIN_SOURCE=root.as_posix() + "/",
                     OPENIEC61850_OBTAIN_PYTHON=sys.executable,
                     OPENIEC61850_OBTAIN_CANCEL_PROXY=str(Path(__file__).with_name("file_ack_proxy.py"))),
        )
        if result.returncode or "1 passed; 0 failed; 0 ignored" not in result.stdout:
            raise RuntimeError(result.stdout + result.stderr)
        expected = sorted(f"PASS caller destination {name} bytes={size} outcome={outcome}"
                          for name, size, outcome in cases)
        observed = sorted(line for line in result.stdout.splitlines()
                          if line.startswith("PASS caller destination "))
        if observed != expected:
            raise RuntimeError(f"Unexpected caller destination matrix: {observed!r}")
        print(result.stdout, end="", flush=True)


def verify_download_storage(run, store, roots, base):
    payload = bytes(range(251)) * 19
    (store / "storage.bin").write_bytes(payload)
    for root in roots:
        with tempfile.TemporaryDirectory(prefix="ied-storage-", dir=root) as folder:
            directory = Path(folder).resolve()
            destination = directory / "download.bin"
            destination.write_bytes(b"old")
            if WINDOWS:
                run("download", "storage.bin", destination, "--sync-directory",
                    success=False, error="directory synchronization unsupported on this platform")
                assert destination.read_bytes() == b"old" and list(directory.iterdir()) == [destination]
                run("download", "storage.bin", destination)
                assert destination.read_bytes() == payload and list(directory.iterdir()) == [destination]
                print("PASS Windows unsupported directory barrier and file-only download", flush=True)
                continue
            filesystem = subprocess.check_output(
                ["findmnt", "-no", "FSTYPE", "-T", str(directory)], text=True).strip()
            for fail_at in (0, 1, 2, 3):
                destination.write_bytes(b"old")
                trace = base / "storage.trace"
                prefix = ["strace", "-y", "-o", str(trace), "-e", "trace=fsync,rename"]
                if fail_at:
                    prefix += ["-e", f"inject=fsync:error=EIO:when={fail_at}"]
                run("download", "storage.bin", destination, "--sync-directory",
                    prefix=prefix, success=not fail_at,
                    error="download published; directory synchronization failed" if fail_at == 3 else None)
                calls = [line for line in trace.read_text().splitlines()
                         if line.startswith(("fsync(", "rename("))]
                # Pin both barriers to this directory and the file barrier to the renamed inode's path.
                expected_count = {0: 4, 1: 1, 2: 2, 3: 4}[fail_at]
                assert len(calls) == expected_count, calls
                def barrier(line, path, failed):
                    assert re.fullmatch(r"fsync\(\d+<" + re.escape(str(path)) + r">\)\s+= " +
                                        (r"-1 EIO .*" if failed else "0"), line), line
                barrier(calls[0], directory, fail_at == 1)
                if len(calls) >= 2:
                    staging = re.search(r"<([^>]+)>", calls[1]).group(1)
                    assert Path(staging).parent == directory and staging.endswith(".part"), staging
                    barrier(calls[1], staging, fail_at == 2)
                if len(calls) == 4:
                    assert re.fullmatch(re.escape(f'rename("{staging}", "{destination}")') + r"\s+= 0", calls[2]), calls
                    barrier(calls[3], directory, fail_at == 3)
                expected = b"old" if fail_at in (1, 2) else payload
                assert destination.read_bytes() == expected and list(directory.iterdir()) == [destination]
            print(f"PASS {filesystem} directory probe, file sync, rename, directory sync and three EIO outcomes", flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tpdu-exponent",type=int,choices=range(7,12))
    parser.add_argument("--mms-pdu",type=int)
    parser.add_argument("--download-storage", type=Path, action="append", metavar="DIRECTORY",
                        help="check download publication in this filesystem; Linux needs strace and findmnt")
    parser.add_argument("--caller-destination", action="store_true",
                        help="test the caller-memory Rust server against the upstream file source")
    parser.add_argument("--host-destination", action="store_true",
                        help="test hosted MMS ObtainFile, SQLite readback and service history")
    args=parser.parse_args()
    transport_args=[] if args.tpdu_exponent is None else ["--tpdu-exponent",str(args.tpdu_exponent)]
    if args.mms_pdu is not None:
        transport_args += ["--mms-pdu",str(args.mms_pdu)]
    revision = subprocess.check_output(
        ["git", "-C", str(ROOT / ".standards/upstream/libiec61850"), "rev-parse", "HEAD"],
        text=True).strip()
    if revision != "664aa00b447292afdf86330745df1b25328aa98f":
        raise RuntimeError("unexpected comparison peer revision")
    if args.host_destination:
        if args.caller_destination:
            parser.error("choose one destination profile")
        peer = build_peer("upstream_obtain_client")
        with tempfile.TemporaryDirectory(prefix="host-obtain-", dir=TARGET) as directory:
            root = Path(directory)
            (root / "data.bin").write_bytes(bytes(index % 251 for index in range(1541)))
            (root / "other.bin").write_bytes(b"replacement")
            (root / "source-name-that-exceeds-a-sixty-four-byte-reverse-open-pdu-budget.bin").write_bytes(b"oversized name")
            result = subprocess.run(["cargo", "test", "--locked", "-p", "openiec61850-server",
                            "--features", "sqlite-files", "--lib", "pinned_host_store_upload",
                            "--", "--ignored", "--nocapture"],
                           cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=180, env=dict(os.environ,
                           OPENIEC61850_OBTAIN_PEER=str(peer), OPENIEC61850_OBTAIN_SOURCE=root.as_posix() + "/"))
            if result.returncode or "1 passed; 0 failed; 0 ignored" not in result.stdout:
                raise RuntimeError(result.stdout + result.stderr)
            print(result.stdout, end="", flush=True)
        return
    if args.caller_destination:
        caller_destination()
        return
    peer_executable = build_peer(
        "upstream_server",
        extra_sources=("examples/server_example_basic_io/static_model.c",),
        extra_includes=("examples/server_example_basic_io",),
    )
    build = subprocess.run(
        ["cargo", "build", "--locked", "--offline", "-p", "openiec61850-server",
         "--example", "ied_application"], cwd=ROOT, capture_output=True, text=True,
        errors="replace", timeout=180, creationflags=FLAGS)
    if build.returncode:
        raise RuntimeError("file client build failed: " + build.stderr[-6000:])
    if not args.download_storage:
        native_build = subprocess.run(
            ["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"],
            cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=180,
            creationflags=FLAGS)
        if native_build.returncode:
            raise RuntimeError("native upload client build failed: " + native_build.stderr[-6000:])
    native_library = TARGET / "debug" / ("openiec61850_ffi.dll" if WINDOWS else "libopeniec61850_ffi.so")
    with tempfile.TemporaryDirectory(prefix="file-peer-", dir=ROOT / "target") as directory:
        base = Path(directory)
        store = base / "filestore"
        store.mkdir()
        (store / "sub").mkdir()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        peer = subprocess.Popen(
            [str(peer_executable), str(port),
             store.as_posix() + "/"], cwd=ROOT, stdin=subprocess.PIPE,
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
                raise RuntimeError("peer readiness timeout")

            def run(*arguments, success=True, error=None, prefix=()):
                result = subprocess.run(
                    [*prefix, str(APPLICATION),
                     f"127.0.0.1:{port}", *transport_args, *map(str, arguments)],
                    capture_output=True, text=True, errors="replace", timeout=40,
                    creationflags=FLAGS)
                if (result.returncode == 0) != success or (
                        error is not None and error not in result.stderr):
                    raise AssertionError((arguments, result.returncode, result.stdout,
                                          result.stderr, "".join(tail)))
                return result

            if args.download_storage:
                verify_download_storage(run, store, args.download_storage, base)
                return
            for size in (0, 512, 65539):
                data = bytes(index % 251 for index in range(size))
                source = base / "source.bin"
                source.write_bytes(data)
                remote = f"uploaded-{size}.bin"
                run("upload", source, remote)
                assert (store / remote).read_bytes() == data
                if size:
                    destination = base / "destination.bin"
                    destination.write_bytes(b"previous destination")
                    run("download", remote, destination)
                    assert destination.read_bytes() == data
                else:
                    # Pinned Windows peer also rejects this with its own client (file error 5).
                    run("download", remote, base / "empty.bin", success=False,
                        error="Negative(")
                    assert not (base / "empty.bin").exists()
                if size == 512:
                    run("rename", remote, "renamed.bin", success=False,
                        error="Negative(")
                    assert (store / remote).read_bytes() == data
                    assert not (store / "renamed.bin").exists()
                run("delete", remote)
                assert not (store / remote).exists()
                print(f"PASS upload {size}, stored bytes, download profile and delete", flush=True)

            for size in (0, 512):
                data = bytes(index % 251 for index in range(size))
                source = base / "bounded-source.bin"
                source.write_bytes(data)
                remote = f"bounded-upload-{size}.bin"
                with LostObtainReplyProxy(port, pass_final_ack=True) as proxy:
                    result = subprocess.run(
                        [str(APPLICATION),
                         f"127.0.0.1:{proxy.port}", "--tpdu-exponent", "9",
                         "--mms-pdu", "128", "upload", str(source), remote],
                        capture_output=True, text=True, errors="replace", timeout=40,
                        creationflags=FLAGS,
                    )
                if result.returncode or not proxy.forwarded_ack.is_set():
                    raise AssertionError(("bounded upload", size, result.stdout, result.stderr))
                assert (proxy.obtain_count, proxy.close_count) == (1, 1)
                assert proxy.read_reply_sizes and max(proxy.read_reply_sizes) <= 128
                if size:
                    assert max(proxy.read_reply_sizes) == 128 and len(proxy.read_reply_sizes) > 1
                else:
                    assert len(proxy.read_reply_sizes) == 1
                assert (store / remote).read_bytes() == data
                run("delete", remote)
                print(f"PASS upload {size} at 128-byte MMS PDU: reverse replies {proxy.read_reply_sizes}", flush=True)

            source = base / "source.bin"
            source.write_bytes(b"nested file")
            run("upload", source, "sub/nested.bin")
            assert (store / "sub/nested.bin").read_bytes() == source.read_bytes()
            run("download", "sub/nested.bin", base / "nested.bin")
            assert (base / "nested.bin").read_bytes() == source.read_bytes()
            run("files", "sub")
            run("delete", "sub/nested.bin")
            run("upload", base / "missing.bin", "missing.bin", success=False)
            run("upload", source, "../escape.bin", success=False)
            destination = base / "preserved.bin"
            destination.write_bytes(b"preserved")
            run("download", "missing.bin", destination, success=False)
            assert destination.read_bytes() == b"preserved"
            assert not list(base.glob(".openiec61850-*.part"))
            assert not (base / "escape.bin").exists()
            print("PASS nested paths, missing source, traversal, atomic failure cleanup", flush=True)
            for size in (0, 512, 65539):
                data = bytes(index % 251 for index in range(size))
                source = base / "lost-ack-source.bin"
                source.write_bytes(data)
                remote = f"lost-ack-{size}.bin"
                with LostObtainReplyProxy(port) as proxy:
                    result = subprocess.run(
                        [str(APPLICATION),
                         f"127.0.0.1:{proxy.port}", *transport_args, "upload", str(source), remote],
                        capture_output=True, text=True, errors="replace", timeout=40,
                        creationflags=FLAGS)
                if result.returncode == 0 or not proxy.dropped:
                    raise AssertionError(("lost final ACK", size, result.returncode,
                                          result.stdout, result.stderr))
                assert proxy.obtain_count == 1 and proxy.close_count == 1
                assert (store / remote).read_bytes() == data
                run("delete", remote)
                assert not (store / remote).exists()
                print(f"PASS lost upload ACK {size}: client failure, committed bytes, one Obtain/Close", flush=True)
            for size in (0, 512, 65539):
                data = bytes(index % 251 for index in range(size))
                for loss in (False, True):
                    remote = f"native-{size}-{int(loss)}.bin"
                    if loss:
                        with LostObtainReplyProxy(port) as proxy:
                            result = native_upload(native_library, proxy.port, remote, data, False)
                        assert proxy.dropped and proxy.obtain_count == 1 and proxy.close_count == 1
                        assert result.invoke_id == proxy.invoke
                    elif size <= 512:
                        with LostObtainReplyProxy(port, pass_final_ack=True) as proxy:
                            result = native_upload(native_library, proxy.port, remote, data, True)
                        assert proxy.forwarded_ack.is_set()
                        assert (proxy.obtain_count, proxy.close_count) == (1, 1)
                        assert result.invoke_id == proxy.invoke
                        assert len(proxy.read_reply_sizes) == 1
                        assert proxy.read_reply_sizes[0] > size
                    else:
                        native_upload(native_library, port, remote, data, True)
                    assert (store / remote).read_bytes() == data
                    run("delete", remote)
                    assert not (store / remote).exists()
                    print(f"PASS C polling upload {size}, lost ACK={loss}: recovery, stored bytes, one transport destroy", flush=True)
                for failure in ("cancel", "timeout"):
                    remote = f"native-{size}-{failure}.bin"
                    with LostObtainReplyProxy(port, hold_open=True) as proxy:
                        result = native_upload(native_library, proxy.port, remote, data, False,
                                               failure=failure, final_ack=proxy.final_ack)
                    assert proxy.final_ack.is_set() and proxy.obtain_count == 1 and proxy.close_count == 1
                    assert result.invoke_id == proxy.invoke
                    assert (store / remote).read_bytes() == data
                    run("delete", remote)
                    assert not (store / remote).exists()
                    print(f"PASS C polling upload {size}, {failure} after peer commit: recovery, exact bytes, no replay", flush=True)
            for failure, after_ack in (("cancel", False), ("timeout", False),
                                       ("cancel", True), ("timeout", True)):
                data = bytes(index % 251 for index in range(512))
                remote = f"native-queued-ack-{failure}-{int(after_ack)}.bin"
                with LostObtainReplyProxy(port, hold_open=True) as proxy:
                    result = native_upload(
                        native_library, proxy.port, remote, data, after_ack,
                        failure=failure, final_ack=proxy.final_ack,
                        forward_final_ack=proxy.forward_final_ack,
                        after_ack=after_ack,
                    )
                assert proxy.forwarded_ack.is_set() and result.invoke_id == proxy.invoke
                assert (proxy.obtain_count, proxy.close_count) == (1, 1)
                assert (store / remote).read_bytes() == data
                run("delete", remote)
                assert not (store / remote).exists()
                order = "processed before" if after_ack else "queued against"
                print(f"PASS C polling upload: final ACK {order} {failure}, exact bytes and no replay", flush=True)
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
