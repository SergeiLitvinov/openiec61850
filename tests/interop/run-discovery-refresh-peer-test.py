"""Native caller-region discovery refresh against a separately linked pinned C server."""
import argparse
from collections import deque
from pathlib import Path
import hashlib
import os
import queue
import re
import socket
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def execute(arguments, env=None, timeout=240):
    result = subprocess.run(arguments, cwd=ROOT, env=env, capture_output=True, text=True,
                            errors="replace", creationflags=FLAGS, timeout=timeout)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-8000:]
                           + result.stderr[-8000:])
    return result.stdout


def accept_output(output):
    observations = re.findall(r"^OBSERVED generation=(\d+) scopes=(\d+) pages=(\d+) "
                              r"attributes=(\d+) hash=(\d+)$", output, re.MULTILINE)
    if [int(row[0]) for row in observations] != [1, 2, 4]:
        raise RuntimeError("Missing whole native observation generations\n" + output)
    if any(int(row[1]) != 2 or int(row[2]) <= 2 or int(row[3]) <= 128 for row in observations):
        raise RuntimeError("Missing multi-domain paging/schema evidence\n" + output)
    if len({row[3:] for row in observations}) != 1:
        raise RuntimeError("Repeated complete observations disagree\n" + output)
    configured = re.findall(r"^CONFIGURED generation=1 scopes=2 pages=(\d+) attributes=(\d+) hash=(\d+)$", output, re.MULTILINE)
    if (len(configured) != 1 or int(configured[0][0]) <= 2
            or configured[0][1:] != observations[0][3:]):
        raise RuntimeError("Configured and automatic observations disagree\n" + output)
    for marker in ("NATIVE DISCOVERY QUOTA PASS retained=2 partial_publications=0",
                   "NATIVE DISCOVERY NEGATIVE PASS correlated=2 identify=2"):
        if marker not in output.splitlines():
            raise RuntimeError("Missing independent quota/negative acceptance\n" + output)
    if not re.search(r"^NATIVE DISCOVERY REFRESH PASS requests=\d+ milliseconds=\d+$", output, re.MULTILINE):
        raise RuntimeError("Missing native acceptance marker\n" + output)


def accept_mutating_output(output):
    expected = [(1, 2, 4, 2), (2, 2, 5, 3), (3, 1, 2, 0), (4, 0, 1, 0), (5, 2, 4, 2)]
    rows = re.findall(r"^MUTATED generation=(\d+) scopes=(\d+) pages=(\d+) attributes=(\d+)$", output, re.MULTILINE)
    if [tuple(map(int, row)) for row in rows] != expected:
        raise RuntimeError("Incomplete changing-directory observations\n" + output)
    if output.splitlines()[-1:] != ["NATIVE MUTATING DISCOVERY PASS connections=1 generations=5 requests=23"]:
        raise RuntimeError("Missing changing-directory completion\n" + output)


def accept_fault_output(output):
    expected = [(1, 0, 0), (2, 1, 0), (3, 2, 0), (4, 0, 0), (5, 3, 0), (6, 4, 1), (7, 0, 0)]
    rows = re.findall(r"^FAULT REFUSED generation=(\d+) pages=(\d+) attributes=(\d+)$", output, re.MULTILINE)
    if [tuple(map(int, row)) for row in rows] != expected:
        raise RuntimeError("Missing exact refusal/recovery evidence\n" + output)
    if output.splitlines()[-1:] != ["NATIVE DISCOVERY FAULTS PASS connections=1 refused=7 identify=8 interleaved=1 uncorrelated_reject=1 requests=24"]:
        raise RuntimeError("Missing fault/interleaving completion\n" + output)


def supervise(peer, consumer, env, *, mutating=False, faults=False, lists=False):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    process = subprocess.Popen([str(peer), str(port)], cwd=ROOT, env=env,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                               errors="replace", bufsize=1, creationflags=FLAGS)
    ready = queue.Queue(maxsize=1)
    tail = deque(maxlen=64)

    def read():
        for line in process.stdout:
            tail.append(line.rstrip())
            if line.startswith("LISTENING "):
                ready.put_nowait(line.strip())

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        if ready.get(timeout=15) != f"LISTENING {port}":
            raise RuntimeError("Wrong comparison listener")
        if lists:
            output = execute([str(consumer), str(port), "--lists"], env)
            if "NATIVE MODEL LISTS PASS revisions=2 domains=2 veto=1 rollback=1" not in output.splitlines():
                raise RuntimeError("Missing model/list reauthorization result")
        elif mutating or faults:
            from discovery_mutation_proxy import ChangingDiscoveryProxy, FaultDiscoveryOracle
            with ChangingDiscoveryProxy(port, oracle=FaultDiscoveryOracle() if faults else None) as proxy:
                output = execute([str(consumer), str(proxy.port), "--faults" if faults else "--mutating"], env, timeout=150)
                if faults:
                    accept_fault_output(output)
                    oracle = proxy.oracle
                    if (oracle.phase != 8 or oracle.remaining or oracle.requests != 24 or
                            oracle.faults != list(range(1, 8)) or oracle.identifies != 8 or
                            not oracle.interleaved or oracle.held is not None or oracle.identify_invoke is not None):
                        raise RuntimeError("Incomplete independent fault/interleaving exchange")
                else:
                    accept_mutating_output(output)
                    if (proxy.oracle.phase != 5 or proxy.oracle.remaining or proxy.oracle.requests != 23
                            or not proxy.oracle.catalog_shift_observed):
                        raise RuntimeError("Incomplete independent changing-directory exchange")
        else:
            output = execute([str(consumer), str(port)], env, timeout=150)
            accept_output(output)
        print(output, end="", flush=True)
        process.stdin.write("\n")
        process.stdin.flush()
        if process.wait(timeout=10) != 0:
            raise RuntimeError("Comparison server failed\n" + "\n".join(tail))
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        reader.join(timeout=5)
        process.stdin.close()
        process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--managed-only", action="store_true")
    parser.add_argument("--lists-only", action="store_true")
    args = parser.parse_args()
    if args.lists_only and args.managed_only:
        parser.error("list profile requires the caller-memory client")
    windows = os.name == "nt"
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected comparison revision")
    if execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Comparison build has the wrong source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if windows else ""
    peer = destination / ("upstream_discovery_server" + suffix)
    consumer = destination / (("managed_discovery_peer" if args.managed_only else "native_discovery_peer") + suffix)
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
    execute(flags + ["-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_discovery_server.c"),
               str(build / "src/libiec61850.a"), str(build / "hal/libhal.a"),
               *(["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]), "-o", str(peer)])
    library = target / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    execute(flags + (["-DOPENIEC_MANAGED_CLIENT"] if args.managed_only else []) + ["-I" + str(ROOT / "crates/openiec61850-ffi/include"),
                     str(ROOT / "tests/interop/native_discovery_peer.c"), str(library),
                     *(["-lws2_32"] if windows else []), "-o", str(consumer)])
    for label, path in (("PEER " + PIN, peer), ("NATIVE", consumer), ("LIBRARY", library)):
        print(f"{label} SHA256 {hashlib.sha256(path.read_bytes()).hexdigest()}", flush=True)
    env = dict(os.environ, PATH=str(library.parent) + os.pathsep + os.environ.get("PATH", ""))
    if not windows:
        env["LD_LIBRARY_PATH"] = str(library.parent) + os.pathsep + env.get("LD_LIBRARY_PATH", "")
    if args.lists_only:
        supervise(peer, consumer, env, lists=True)
        return
    supervise(peer, consumer, env)
    supervise(peer, consumer, env, mutating=True)
    supervise(peer, consumer, env, faults=True)
    print("PASS 3 " + ("managed" if args.managed_only else "caller-memory") + " discovery profiles", flush=True)


if __name__ == "__main__":
    main()
