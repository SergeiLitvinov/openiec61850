"""Bounded caller-memory and owned async SGCB exchange with the separately built pinned peer."""
from collections import deque
from pathlib import Path
import argparse
import hashlib
import os
import socket
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
PIN = "664aa00b447292afdf86330745df1b25328aa98f"


def build_peer():
    source = ROOT / ".standards/upstream/libiec61850"
    windows = os.name == "nt"
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    git = ["git"]
    if not windows and source.as_posix().startswith("/mnt/c/"):
        git.extend(["-c", "core.filemode=false", "-c", "core.autocrlf=true"])
    git.extend(["-C", str(source)])
    if (subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != PIN
            or subprocess.check_output([*git, "status", "--porcelain"], text=True).strip()):
        raise RuntimeError("Settings peer requires the clean pinned checkout")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    cache = (build / "CMakeCache.txt").read_text()
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in cache.casefold():
        raise RuntimeError("Settings peer build has the wrong source identity")
    subprocess.run(["cmake", "-S", str(source), "-B", str(build),
                    "-DCONFIG_IEC61850_SG_RESVTMS=1"], cwd=ROOT, check=True, creationflags=FLAGS)
    subprocess.run(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"],
                   cwd=ROOT, check=True, creationflags=FLAGS)
    executable = target / "interop" / ("upstream_settings_server.exe" if windows else "upstream_settings_server")
    executable.parent.mkdir(parents=True, exist_ok=True)
    includes = ("hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging")
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
        + ["-I" + str(source / item) for item in includes]
        + [str(ROOT / "tests/interop/upstream_settings_server.c"), str(build / "src/libiec61850.a"),
           str(build / "hal/libhal.a")] + (["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]) + ["-o", str(executable)],
        cwd=ROOT, check=True, creationflags=FLAGS,
    )
    print(f"PEER {PIN} SHA256 {hashlib.sha256(executable.read_bytes()).hexdigest()}", flush=True)
    return executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument("--owned-only", action="store_true", help="Only test the owned async facade")
    subset.add_argument("--native-only", action="store_true", help="Only test the compiled C arena consumer")
    subset.add_argument("--managed-only", action="store_true", help="Only test the library-owned C consumer")
    args = parser.parse_args()
    executable = build_peer()
    modes = () if args.owned_only or args.native_only or args.managed_only else ("normal", "deny-select", "expire-stage", "expire-confirm",
                 "takeover-stage", "takeover-confirm", "takeover-release",
                 "lost-confirm-ack", "lost-release-ack",
                 "aggregate-confirm", "aggregate-release", "aggregate-expire-confirm",
                 "aggregate-lost-confirm-ack", "aggregate-lost-release-ack",
                 "pressure-preflight", "pressure-first", "pressure-middle")
    for mode in modes:
        run(executable, mode)
    owned_modes = () if args.native_only or args.managed_only else ("confirm", "release", "deny-select", "expire-stage", "expire-confirm",
                 "drop-stage", "lost-confirm-ack", "lost-release-ack", "aggregate-confirm", "aggregate-release",
                 "aggregate-all-denied", "takeover-stage", "takeover-confirm", "takeover-release")
    for mode in owned_modes:
        run(executable, mode, owned=True)
    if not args.owned_only:
        native_modes=("confirm", "release", "deny-select", "expire-stage", "expire-confirm",
                     "drop-stage", "lost-confirm-ack", "lost-release-ack", "engineering-loss",
                     "takeover-stage", "takeover-confirm", "takeover-release",
                     "aggregate-confirm", "aggregate-release", "aggregate-expire-confirm",
                     "aggregate-lost-confirm-ack", "aggregate-lost-release-ack",
                     "aggregate-engineering-loss", "aggregate-all-denied")
        owners=(True,) if args.managed_only else (False,) if args.native_only else (False,True)
        for managed in owners:
            consumer=build_native(managed=managed)
            for mode in native_modes:
                run(executable, mode, native=consumer)
            for edition in ("1", "2", "2.1"):
                run(executable, "lost-activate-ack", native=consumer, edition=edition)


def build_native(managed=False):
    subprocess.run(["cargo", "build", "--locked", "-p", "openiec61850-ffi"], cwd=ROOT,
                   check=True, creationflags=FLAGS)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    label = "managed_settings_peer" if managed else "native_settings_peer"
    consumer = destination / (label + (".exe" if os.name == "nt" else ""))
    library = target / "debug" / ("openiec61850_ffi.dll" if os.name == "nt" else "libopeniec61850_ffi.so")
    command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
               str(ROOT / "tests/interop/native_settings_peer.c"), str(library)]
    if managed:
        command.append("-DOPENIEC_MANAGED_CLIENT")
    if os.name == "nt":
        command.append("-lws2_32")
    subprocess.run(command + ["-o", str(consumer)], cwd=ROOT, check=True, creationflags=FLAGS)
    print(f"NATIVE {'MANAGED' if managed else 'ARENA'} SHA256 {hashlib.sha256(consumer.read_bytes()).hexdigest()}",flush=True)
    print(f"LIBRARY SHA256 {hashlib.sha256(library.read_bytes()).hexdigest()}",flush=True)
    return consumer


def run(executable, mode, owned=False, native=None, edition=None):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    peer_mode = mode if mode in ("deny-select", "expire-stage", "expire-confirm") or (not owned and not native) else "normal"
    if native and mode.startswith("aggregate-") and mode != "aggregate-expire-confirm":
        peer_mode = "aggregate-stable"
    peer = subprocess.Popen(
        [str(executable), str(port), peer_mode] + ([edition] if edition else []),
        cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        creationflags=FLAGS)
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
        env = dict(os.environ, OPENIEC61850_SETTINGS_PEER=f"127.0.0.1:{port}", OPENIEC61850_SETTINGS_PEER_MODE=mode)
        if owned:
            env["OPENIEC61850_OWNED_SETTINGS_MODE"] = mode
        command = ([str(native), str(port), mode] if native else
                   ["cargo", "test", "--locked", "-p", "openiec61850-mms", "--test", "owned_settings_peer",
                    "pinned_upstream_owned_settings"] if owned else
                   ["cargo", "test", "--locked", "-p", "openiec61850-server", "--lib", "pinned_upstream_caller_settings"])
        if native:
            library_dir = native.parent.parent / "debug"
            env["PATH"] = str(library_dir) + os.pathsep + env.get("PATH", "")
            env["LD_LIBRARY_PATH"] = str(library_dir) + os.pathsep + env.get("LD_LIBRARY_PATH", "")
        result = subprocess.run(
            command if native else command + ["--", "--ignored", "--nocapture"],
            cwd=ROOT, env=env, capture_output=True, text=True, errors="replace",
            timeout=120, creationflags=FLAGS)
        binding='managed' if native and native.name.startswith('managed_') else 'native' if native else 'owned' if owned else 'caller'
        print(f"PROFILE {binding} {mode}{' edition=' + edition if edition else ''}\n{result.stdout}", end="", flush=True)
        if result.returncode or ("NATIVE SGCB " if native else "1 passed; 0 failed") not in result.stdout:
            raise AssertionError(result.stderr + "\nPEER:\n" + "".join(tail))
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
    if mode == "lost-activate-ack" and "SGCB callbacks activate=1 confirm=0" not in "".join(tail).splitlines():
        raise AssertionError("Expected exactly one applied activation: " + "".join(tail))


if __name__ == "__main__":
    main()
