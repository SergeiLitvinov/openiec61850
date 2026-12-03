"""Managed public C CO/RCB clients against a separately linked pinned public-API peer."""
from collections import deque
from pathlib import Path
import argparse
import hashlib
import os
import re
import socket
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
MODES = tuple(f"control-{n}" for n in range(1, 5)) + ("cancel-2", "cancel-4", "fail-3", "fail-4") + tuple(
    f"{prefix}-{n}" for prefix in ("rcb", "deny-rcb", "deny-meta", "report-owned", "report-revoke", "report-rebind", "queue-owned", "queue-revoke", "queue-rebind", "pool-mixed", "pool-revoke", "pool-stop", "pool-swap", "group-mixed", "group-revoke", "group-stop", "group-swap", "group-pressure") for n in (1, 2))


def execute(arguments):
    result = subprocess.run(arguments, cwd=ROOT, capture_output=True, text=True, errors="replace",
                            timeout=300, creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-8000:] + result.stderr[-8000:])
    return result.stdout


def run(peer, native, mode):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    tail = deque(maxlen=80)
    ready = threading.Event()
    process = subprocess.Popen([str(peer), str(port), mode], cwd=ROOT, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)

    def drain():
        for line in process.stdout:
            tail.append(line.decode(errors="replace"))
            if line.startswith(b"LISTENING "):
                ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    result = None
    try:
        if not ready.wait(5):
            raise RuntimeError("Peer readiness timeout")
        env = dict(os.environ)
        env["PATH"] = str(ROOT / "target/debug") + os.pathsep + env.get("PATH", "")
        result = subprocess.run([str(native), str(port), mode], cwd=ROOT, env=env,
                                capture_output=True, text=True, errors="replace", timeout=25, creationflags=FLAGS)
    finally:
        try:
            process.stdin.write(b"\n")
            process.stdin.flush()
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
            process.wait(timeout=5)
        reader.join(timeout=1)
        process.stdin.close()
        process.stdout.close()
    raw = "".join(tail)
    if process.returncode or result is None or result.returncode:
        raise RuntimeError(f"PROFILE {mode}\n" + (result.stdout + result.stderr if result else "") + "\nPEER\n" + raw)
    marker = "MANAGED CONTROL PASS" if mode.startswith(("control-", "cancel-", "fail-")) else "MANAGED RCB PASS"
    if mode.startswith("queue-"):
        marker = "MANAGED QUEUE PASS"
    if mode.startswith(("pool-","group-")):
        marker = "MANAGED POOL PASS"
    if f"{marker} mode={mode} " not in result.stdout or "original=1" not in result.stdout:
        raise RuntimeError("Missing original-client acceptance\n" + result.stdout)
    counts = re.findall(rf"MANAGED PEER mode={re.escape(mode)} operates=(\d+) selected=(\d+) cancelled=(\d+) errors=(\d+) reads=(\d+) writes=(\d+) denied=(\d+)", raw)
    if len(counts) != 1:
        raise RuntimeError("Missing independent public callback accounting\n" + raw)
    operates, selected, cancelled, errors, reads, writes, denied = map(int, counts[0])
    kind = int(mode.rsplit("-", 1)[1])
    if errors:
        raise RuntimeError("Peer observed wrong ctlNum/origin/check/value\n" + raw)
    if marker == "MANAGED CONTROL PASS":
        expected = (0 if mode.startswith("cancel-") else 1, int(kind in (2, 4)), int(mode.startswith("cancel-")))
        if (operates, selected, cancelled) != expected or reads or writes or denied:
            raise RuntimeError("Unexpected original control actions/replay\n" + raw)
    elif mode.startswith(("pool-","group-")):
        revoke = "-revoke-" in mode
        stopped = "-stop-" in mode
        expected = (9,20,0) if stopped else (17,23,0) if revoke else (25,25 if "-pressure-" in mode else 24,0)
        if operates or selected or cancelled or (reads,writes,denied) != expected:
            raise RuntimeError("Wrong independent two-RCB accounting\n" + raw)
        first_reads = (5 if kind == 1 else 4) if revoke or stopped else (13 if kind == 1 else 12)
        second_reads = (4 if kind == 1 else 5) if stopped else (12 if kind == 1 else 13)
        row = f"POOL PEER first_reads={first_reads} first_writes={10 if revoke or stopped else 13 if '-pressure-' in mode else 12} second_reads={second_reads} second_writes={10 if stopped else 13 if revoke else 12}"
        if row not in raw or f"received={3 if '-pressure-' in mode else 2}/{3 if revoke else 2} delivered={3 if '-pressure-' in mode else 2}/{3 if revoke else 2} revoked={int(revoke)} stopped={int(stopped)} connections=1 metadata_requeries=0 original=1" not in result.stdout:
            raise RuntimeError("Missing isolated owner/queue/source evidence\n" + result.stdout + raw)
    elif mode.startswith("queue-"):
        expected = ((5 if kind == 1 else 4), 9, 0) if mode.startswith("queue-revoke-") else (
            (18 if kind == 1 else 16), 22, 0) if mode.startswith("queue-rebind-") else ((13 if kind == 1 else 12), 13, 0)
        if operates or selected or cancelled or (reads,writes,denied) != expected:
            raise RuntimeError("Unexpected original queue lifecycle accounting\n" + raw)
        reports = 1 if mode.startswith("queue-revoke-") else 2 if mode.startswith("queue-rebind-") else 3
        pressure = int(mode.startswith("queue-owned-"))
        duplicates = int(mode == "queue-rebind-2")
        if f"reports={reports} gi={reports} pressure={pressure} duplicates={duplicates} original=1" not in result.stdout:
            raise RuntimeError("Missing FIFO pressure/revocation/delivery evidence\n" + result.stdout)
    else:
        expected = ((2 if kind==1 else 1),7,1) if mode.startswith("deny-rcb-") else (
            (5 if kind==1 else 4),8,1) if mode.startswith("deny-meta-") else (
            (5 if kind==1 else 4),9,0) if mode.startswith("report-revoke-") else (
            (18 if kind==1 else 16),22,0) if mode.startswith("report-rebind-") else ((13 if kind==1 else 12),11,0)
        if operates or selected or cancelled or (reads,writes,denied) != expected:
            raise RuntimeError("Unexpected original report service accounting\n" + raw)
        if mode.startswith(("rcb-","report-owned-","report-rebind-")) and "readback=8" not in result.stdout:
            raise RuntimeError("Missing complete post-release scalar readback")
        if mode.startswith("report-") and "owned=1" not in result.stdout:
            raise RuntimeError("Missing source-bound managed report workflow")
        if mode.startswith(("report-revoke-","report-rebind-")) and "revoked=1" not in result.stdout:
            raise RuntimeError("Missing irreversible source revocation")
        if mode.startswith("report-"):
            reports=2 if mode.startswith("report-rebind-") else 1
            duplicates=int(mode=="report-rebind-2")
            if f"reports={reports} gi={reports} " not in result.stdout or f"duplicates={duplicates} original=1" not in result.stdout:
                raise RuntimeError("Missing qualified delivery/known buffered duplicate accounting")
    print(result.stdout, end="", flush=True)
    print(raw, end="", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=MODES, action="append",
                        help="run a selected profile (repeat to reuse one peer and library build)")
    args = parser.parse_args()
    if os.name != "nt":
        raise RuntimeError("This supervisor requires Windows GNU")
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN or execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be the clean selected pin")
    build = ROOT / "target/upstream-peer-build"
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Peer build has the wrong source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    destination = ROOT / "target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / "upstream_managed_services_server.exe"
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_managed_services_server.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a"), "-lws2_32", "-lwinmm", "-o", str(peer)])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    native = destination / "native_managed_services.exe"
    library = ROOT / "target/debug/openiec61850_ffi.dll"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
             str(ROOT / "tests/interop/native_managed_services.c"), str(library), "-lws2_32", "-o", str(native)])
    for label, artifact in (("PEER " + PIN, peer), ("NATIVE", native), ("LIBRARY", library)):
        print(f"{label} SHA256 {hashlib.sha256(artifact.read_bytes()).hexdigest()}", flush=True)
    # Disposable separate association/server: never preselect the actual client workflow.
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1",0))
        probe_port=reservation.getsockname()[1]
    probe=subprocess.run([str(peer),str(probe_port),"control-2","--probe-token"],input="\n",cwd=ROOT,
                         capture_output=True,text=True,errors="replace",timeout=15,creationflags=FLAGS)
    if probe.returncode or "PUBLIC SBO TOKEN PeerLD0/CSWI1$CO$Pos\n" not in probe.stdout:
        raise RuntimeError("Declared peer token changed\n"+probe.stdout+probe.stderr)
    print("DECLARED TOKEN public probe accepted",flush=True)
    modes = tuple(args.profile) if args.profile else MODES
    for mode in modes:
        print("PROFILE " + mode, flush=True)
        run(peer, native, mode)
    print(f"PASS {len(modes)} managed CO/RCB profiles", flush=True)


if __name__ == "__main__":
    main()
