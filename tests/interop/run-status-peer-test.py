"""Pinned external MMS client against our native C IED server (Windows GNU and Linux)."""
from collections import deque
from pathlib import Path
import argparse
import hashlib
import os
import socket
import subprocess
import sys
import threading

from file_ack_proxy import confirmed_pdu, tlv

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def execute(args, env=None):
    result = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True,
                            errors="replace", creationflags=FLAGS, timeout=180)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, args)) + "\n" + result.stdout[-6000:] + result.stderr[-6000:])
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-sdk", type=Path, help="exercise native Status profiles with this installed SDK")
    parser.add_argument("--scl-role", action="store_true", help="Run the SCL role refresh/revocation peer instead of Status")
    args = parser.parse_args()
    sdk = args.installed_sdk
    if sdk:
        sdk = sdk.resolve()
    if sys.platform not in ("win32", "linux"):
        raise RuntimeError("This harness requires Windows GNU or Linux")
    windows = sys.platform == "win32"
    upstream = ROOT / ".standards/upstream/libiec61850"
    revision = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if revision != PIN or subprocess.check_output(["git", "-C", str(upstream), "status", "--porcelain"]):
        raise RuntimeError("Expected clean pinned upstream checkout")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + upstream.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Peer build does not belong to the pinned source checkout")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "4"])
    if sdk is None:
        execute(["cargo", "build", "--locked", "-p", "openiec61850-ffi"])
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if windows else ""
    client_name = "upstream_scl_role_client" if args.scl_role else "upstream_status_client"
    server_name = "native_scl_role_server" if args.scl_role else "native_status_server"
    client = destination / (client_name + suffix)
    server = destination / (server_name + suffix)
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls"]
    peer_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    capture = [] if args.scl_role else [str(ROOT / "tests/interop/status_wire_capture.c"),
                                         "-Wl,--wrap=Socket_read", "-Wl,--wrap=Socket_write"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(upstream / item) for item in includes]
            + [str(ROOT / "tests/interop" / (client_name + ".c"))] + capture
            + [str(build / "src/libiec61850.a"), str(build / "hal/libhal.a")] + peer_libs + ["-o", str(client)])
    library = target / ("debug/openiec61850_ffi.dll" if windows else "debug/libopeniec61850_ffi.so")
    headers = ROOT / "crates/openiec61850-ffi/include"
    if sdk is not None:
        library = sdk / ("bin/openiec61850_ffi.dll" if windows else "lib/libopeniec61850_ffi.so")
        headers = sdk / "include"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(headers), str(ROOT / "tests/interop" / (server_name + ".c")), str(library), "-o", str(server)])
    env = os.environ.copy()
    loader_path = "PATH" if windows else "LD_LIBRARY_PATH"
    env[loader_path] = os.pathsep.join(filter(None, (str(library.parent), env.get(loader_path))))
    print("PEER " + revision, flush=True)
    for name, file in [("CLIENT", client), ("NATIVE", server), ("DLL" if windows else "SO", library)]:
        print(name + " SHA256 " + hashlib.sha256(file.read_bytes()).hexdigest(), flush=True)
    if args.scl_role:
        run(client, server, env, 0, 0, "scl-role")
        return
    profiles = [(logical, physical, "states") for logical in range(4) for physical in range(4)]
    profiles += [(0, 0, "dynamic"), (0, 0, "deny"), (0, 0, "max-detail")]
    profiles += [(0, 0, mode) for mode in ("callback", "callback-max-detail", "keep", "deny-handler", "invalid-permit",
                                          "reject", "bad-enum", "bad-padding", "oversize", "alias", "lifecycle")]
    for logical, physical, mode in profiles:
        run(client, server, env, logical, physical, mode)
    print(f"PASS {len(profiles)} native-server profiles; false/true Status then permitted Identify", flush=True)
    if sdk is not None:
        return
    grouped = execute(["cargo", "test", "--locked", "-p", "openiec61850-ffi", "--no-default-features",
             "--features", "caller-server", "--test", "caller_server",
             "pinned_upstream_group_", "--", "--ignored", "--test-threads=1"],
            dict(env, OPENIEC61850_GROUP_STATUS_PEER=str(client)))
    if "test result: ok. 2 passed; 0 failed" not in grouped:
        raise RuntimeError("Expected two executed upstream group scenarios\n" + grouped)
    print("PASS grouped upstream Identify: TCP transport loss and deadline recovery", flush=True)


def ber_fields(data):
    pos = 0
    while pos < len(data):
        tag, _, start, pos = tlv(data, pos)
        yield tag, data[start:pos]


def wire_messages(trace, direction):
    prefix = direction + " "
    stream = bytes.fromhex("".join(line[len(prefix):] for line in trace.splitlines() if line.startswith(prefix)))
    while stream:
        length = int.from_bytes(stream[2:4], "big")
        if stream[:2] != b"\x03\x00" or not 7 <= length <= len(stream):
            raise ValueError(f"Incomplete {direction} TPKT")
        data = confirmed_pdu(stream[:length])
        stream = stream[length:]
        if data and data[0] in (0xa0, 0xa1, 0xa2):
            (tag, body), = ber_fields(data)
            (id_tag, encoded_id), service = ber_fields(body)
            if id_tag != (0x80 if tag == 0xa2 else 2) or not encoded_id:
                raise ValueError("Unexpected MMS invoke ID")
            yield int.from_bytes(encoded_id, "big"), tag, service


def verify_status_wire(trace):
    requests = list(wire_messages(trace, "TX"))
    replies = list(wire_messages(trace, "RX"))
    if len(requests) != 8 or len(replies) != 8 or len({req[0] for req in requests}) != 8:
        raise ValueError(f"Expected seven Status exchanges and Identify: {requests!r}, {replies!r}")
    detail_a = bytes.fromhex("04 a0")
    detail_b = bytes.fromhex("05 c3 a0")
    expected = [(2, 1, detail_a), None, (2, 1, detail_a), (1, 3, detail_b),
                None, (1, 3, detail_b), (3, 2, b"")]
    for index, ((invoke, tx, request), (received, rx, response)) in enumerate(zip(requests, replies)):
        if invoke != received or tx != 0xa0:
            raise ValueError(f"Uncorrelated MMS exchange {index}")
        if index == 7:
            if request != (0x82, b"") or rx != 0xa1 or response[0] != 0xa2:
                raise ValueError("Missing final Identify")
            continue
        if request[0] != 0x80 or len(request[1]) != 1 or bool(request[1][0]) != bool(index % 2):
            raise ValueError(f"Unexpected Status request {index}: {request!r}")
        if expected[index] is None:
            if rx != 0xa2 or response[0] != 0xa2:
                raise ValueError(f"Expected ConfirmedError for request {index}")
            continue
        logical, physical, bits = expected[index]
        fields = [(0x80, bytes([logical])), (0x81, bytes([physical]))]
        if bits:
            fields.append((0x82, bits))
        if rx != 0xa1 or response[0] != 0xa0 or list(ber_fields(response[1])) != fields:
            raise ValueError(f"Wrong Status response {index}: {response!r}, expected {fields!r}")
    print("PASS lifecycle wire: original/rollback/replacement/retained/absent localDetail", flush=True)


def run(client, server, env, logical, physical, mode):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    arguments = [str(port), str(logical), str(physical), mode]
    process = subprocess.Popen([str(server)] + arguments, cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)
    ready = threading.Event()
    tail = deque(maxlen=40)

    def drain():
        for line in process.stdout:
            tail.append(line.decode(errors="replace"))
            if line.startswith(b"LISTENING "):
                ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        if not ready.wait(5):
            raise RuntimeError("Native server readiness failed: " + "".join(tail))
        peer_env = dict(env, OPENIEC61850_STATUS_WIRE="1") if mode == "lifecycle" else env
        result = subprocess.run([str(client)] + arguments, cwd=ROOT, env=peer_env,
                                capture_output=True, text=True, errors="replace",
                                timeout=10, creationflags=FLAGS)
        if result.returncode:
            raise RuntimeError(f"Peer client failed {mode} {logical}/{physical}\n" + result.stdout[-6000:] + result.stderr[-6000:])
        if mode == "lifecycle":
            verify_status_wire(result.stderr)
        if process.wait(timeout=5) != 0:
            raise RuntimeError("Native server exit failed: " + "".join(tail))
        print(f"PASS {mode} {logical}/{physical}", flush=True)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        reader.join(timeout=2)
        process.stdout.close()


if __name__ == "__main__":
    main()
