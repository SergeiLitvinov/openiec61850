"""Official native SCL binding API against a separately linked, pinned public upstream peer."""
from collections import deque
from contextlib import nullcontext
from pathlib import Path
import hashlib
import importlib.util
import os
import queue
import re
import socket
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("scl_binding_gate", Path(__file__).with_name("scl_binding_gate.py"))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
REFUSALS = {1: (2, 4), 2: (10, 22), 3: (11, 23), 4: (3, 6), 5: (3, 5),
            6: (9, 8), 7: (9, 9), 8: (5, 11), 9: (11, 13),
            10: (10, 13), 11: (4, 13), 12: (6, 13), 13: (8, 13),
            14: (12, 13), 15: (13, 13), 16: (12, 17), 17: (11, 17),
            18: (5, 12), 19: (5, 12), 20: (5, 12), 21: (2, 13),
            22: (3, 14), 23: (7, 14), 24: (13, 23), 25: (12, 22),
            26: (6, 4), 27: (3, 15), 28: (7, 6), 29: (7, 5)}
DISCONNECTED = {16, 17, 19, 20}
DENIED = set(range(9, 16)) | {21}
DELAYS = {16: 2, 17: 1}
READS = (12, 2, 3, 4, 4, 4, 9, 9, 5, 4, 3, 5, 6, 9, 7, 8, 6, 3, 5, 4, 4, 2, 4, 8, 8, 7, 6, 4, 8, 8)
DIRECTORIES = (4, 0, 0, 0, 1, 1, 2, 2, 1, 0, 0, 1, 1, 2, 1, 1, 1, 0, 1, 1, 1, 0, 1, 2, 1, 1, 1, 0, 2, 2)
ADMITTED = "ADMITTED members=3 inputs=3 schemas=3 values=3 named=1 indexed=1 foreign=1 cancelled=1 detached=1 limits=1"


def execute(arguments, env=None, timeout=180):
    result = subprocess.run(arguments, cwd=ROOT, env=env, capture_output=True, text=True,
                            errors="replace", creationflags=FLAGS, timeout=timeout)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-6000:] + result.stderr[-6000:])
    return result.stdout


def accept_output(output, buffered, mode):
    expected = (ADMITTED if mode == 0 else
                f"REFUSED mode={mode} stage={REFUSALS[mode][0]} reason={REFUSALS[mode][1]} ready={int(mode not in DISCONNECTED)} partial=0")
    lines = output.splitlines()
    if lines != [expected, f"NATIVE BINDING PASS buffered={buffered} mode={mode}"]:
        raise RuntimeError("Incomplete or inconsistent native binding evidence\n" + output)


def accept_peer(output, mode, buffered=0):
    matches = re.findall(r"^PEER PASS reads=(\d+) writes=(\d+) observer_writes=(\d+) denied=(\d+) delayed=(\d+) directories=(\d+) directory_denied=(\d+) definitions=(\d+)$", output, re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError("Missing independent access-policy observation\n" + output)
    actual = tuple(map(int, matches[0]))
    writes = (1 if buffered else 2) if mode in (24, 25, 26) else 0
    expected = (READS[mode], writes, 0, int(mode in DENIED), DELAYS.get(mode, 0), DIRECTORIES[mode], int(mode in (22,23)), 3 if mode>=28 else 0)
    if actual != expected:
        raise RuntimeError("Unexpected peer access/side-effect counters\n" + output)


def supervise(peer, consumer, mutator, env, buffered, mode):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    process = subprocess.Popen([str(peer), str(port), str(buffered), str(mode)], cwd=ROOT,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, encoding="utf-8", errors="replace", bufsize=1,
                               creationflags=FLAGS)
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
        if ready.get(timeout=10) != f"LISTENING {port}":
            raise RuntimeError("Wrong upstream listener\n" + "\n".join(tail))
        mutations = []
        if mode>=28:
            initialized=execute([str(mutator),str(port),str(buffered),str(mode),"initial"],timeout=10)
            if initialized!=f"INITIALIZED mode={mode} members=3 definitions=1\n":
                raise RuntimeError("Incomplete dynamic DataSet setup: "+initialized)
            print(initialized,end="",flush=True)
        def mutate():
            result = execute([str(mutator), str(port), str(buffered), str(mode)], timeout=10)
            expected = (f"REDEFINED mode={mode} members={3 if mode==28 else 2} definitions=2\n" if mode>=28 else
                        f"MUTATED mode={mode} writes={1 if buffered else 2}\n")
            if result != expected:
                raise RuntimeError("Incomplete independent mutation evidence: "+result)
            mutations.append(result)
        gate = GATE.LoopbackGate(port, mode, mutate) if mode >= 24 else nullcontext(None)
        with gate as proxy:
            consumer_port = proxy.port if proxy else port
            output = execute([str(consumer), str(consumer_port), str(buffered), str(mode)], env, timeout=20)
        if mode >= 24 and len(mutations) != int(mode != 27):
            raise RuntimeError("Wrong independent mutation count")
        accept_output(output, buffered, mode)
        process.stdin.write("\n")
        process.stdin.flush()
        if process.wait(timeout=8):
            raise RuntimeError("Upstream teardown failed\n" + "\n".join(tail))
        reader.join(timeout=3)
        if reader.is_alive():
            raise RuntimeError("Upstream output did not close")
        accept_peer("\n".join(tail), mode, buffered)
        print(output, end="", flush=True)
        for mutation in mutations:
            print(mutation, end="", flush=True)
        if mode >= 24:
            print(f"GATE PASS mode={mode} hits=1 mutations={len(mutations)} request_tag_changes={int(mode==27)}", flush=True)
        print(tail[-1], flush=True)
    except Exception as error:
        raise RuntimeError(f"Binding profile buffered={buffered} mode={mode}: {error}\n"
                           + "\n".join(tail)) from error
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=8)
        reader.join(timeout=3)
        process.stdin.close()
        process.stdout.close()


def main():
    if sys.platform not in ("win32", "linux"):
        raise RuntimeError("The binding matrix requires Windows GNU or Linux")
    windows = os.name == "nt"
    suffix = ".exe" if windows else ""
    system_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected upstream revision")
    if execute(["git", "-C", str(source), "status", "--porcelain"]):
        raise RuntimeError("Upstream comparison checkout must be clean")
    build = ROOT / ("target/upstream-report-wire-build" if windows else "target/upstream-report-wire-build-linux")
    configure = ["cmake", "-S", str(source), "-B", str(build),
                 "-DDEBUG_COTP=OFF", "-DDEBUG_ISO_SERVER=OFF"]
    if windows:
        configure.extend(["-G", "MinGW Makefiles"])
    execute(configure)
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Upstream build has another source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    destination = ROOT / "target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / ("upstream_scl_binding_server" + suffix)
    mutator = destination / ("upstream_scl_binding_mutator" + suffix)
    consumer = destination / ("native_scl_binding_client" + suffix)
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / part) for part in includes]
            + [str(ROOT / "tests/interop/upstream_scl_binding_server.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a")] + system_libs + ["-o", str(peer)])
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / part) for part in includes]
            + [str(ROOT / "tests/interop/upstream_scl_binding_mutator.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a")] + system_libs + ["-o", str(mutator)])
    target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    library = target / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
             str(ROOT / "tests/interop/native_scl_binding_client.c"), str(library), "-o", str(consumer)])
    print("PEER " + PIN + " SHA256 " + hashlib.sha256(peer.read_bytes()).hexdigest(), flush=True)
    print("CONSUMER SHA256 " + hashlib.sha256(consumer.read_bytes()).hexdigest(), flush=True)
    print("MUTATOR SHA256 " + hashlib.sha256(mutator.read_bytes()).hexdigest(), flush=True)
    print("LIBRARY SHA256 " + hashlib.sha256(library.read_bytes()).hexdigest(), flush=True)
    env = dict(os.environ)
    loader = "PATH" if windows else "LD_LIBRARY_PATH"
    env[loader] = os.pathsep.join(filter(None, [str(library.parent), env.get(loader)]))
    instances = destination / ("native_scl_instances" + suffix)
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
             str(ROOT / "tests/interop/native_scl_instances.c"), str(library), "-o", str(instances)])
    report = execute([str(instances), str(ROOT / "crates/openiec61850-scl/tests/fixtures/v1/instance_navigation.cid")], env)
    if not {"NATIVE SCL ENUM CHOICES PASS", "NATIVE SCL SCALAR METADATA PASS"}.issubset(report.splitlines()):
        raise RuntimeError("Missing native prepared enum catalog result")
    print(report, end="", flush=True)
    for buffered in (0, 1):
        for mode in range(30):
            supervise(peer, consumer, mutator, env, buffered, mode)
    print("PASS 60 pinned SCL binding/schema profiles", flush=True)


if __name__ == "__main__":
    main()
