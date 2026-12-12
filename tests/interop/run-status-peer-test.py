"""Pinned external MMS client against our native C IED server (Windows GNU and Linux)."""
from collections import deque
from pathlib import Path
import argparse
import statistics
import hashlib
import os
import socket
import subprocess
import sys
import threading
import tempfile
from status_tls_adapter import credentials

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


def main(argv=None, *, installed=None, peer_build=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-sdk", type=Path, help="exercise native Status profiles with this installed SDK")
    parser.add_argument("--scl-role", action="store_true", help="Run the SCL role refresh/revocation peer instead of Status")
    parser.add_argument("--native-tls", action="store_true", help="Direct mbedTLS client and certificate file policies")
    parser.add_argument("--crl-series", action="store_true", help="Repeat the loaded native TLS case 20 times")
    parser.add_argument("--parallel-crl", action="store_true", help="Ten pairs of writers on one persistent server")
    parser.add_argument("--selective-crl", action="store_true", help="Revoke one of two concurrent writers")
    parser.add_argument("--late-crl", action="store_true", help="Revoke one writer at reverse FileClose")
    parser.add_argument("--independent-status", action="store_true", help="Repeat Status with pinned csp0924 client")
    parser.add_argument("--independent-role", action="store_true", help="Compare SCL roles with both pinned clients")
    parser.add_argument("--paired-tls", action="store_true", help="Compare four direct TLS certificate profiles")
    parser.add_argument("--paired-files", action="store_true", help="Compare live CRL revocation during ObtainFile")
    argv = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(argv)
    if args.paired_files:
        if len(argv) != 1:
            parser.error("--paired-files must be used alone")
        args.native_tls = True
    if args.paired_tls:
        if len(argv) != 1:
            parser.error("--paired-tls must be used alone")
        args.native_tls = True
    args.scl_role |= args.independent_role
    if args.independent_status and (args.scl_role or args.native_tls):
        parser.error("--independent-status requires the Status suite")
    if args.late_crl and not args.native_tls:
        parser.error("--late-crl requires --native-tls")
    if args.selective_crl and not args.native_tls:
        parser.error("--selective-crl requires --native-tls")
    if args.parallel_crl and not args.native_tls:
        parser.error("--parallel-crl requires --native-tls")
    if args.crl_series and not args.native_tls:
        parser.error("--crl-series requires --native-tls")
    if args.native_tls and args.scl_role:
        parser.error("Choose a single peer profile")
    sdk = installed[0] if installed else args.installed_sdk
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
    if peer_build is not None:
        build = peer_build
        if not build.exists():
            execute(["cmake", "-S", str(upstream), "-B", str(build), "-G", "Ninja",
                     "-DCMAKE_C_COMPILER=gcc", "-DCMAKE_CXX_COMPILER=g++",
                     "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTS=OFF", "-DBUILD_EXAMPLES=OFF"])
    extra = []
    if args.native_tls:
        suffix = "" if windows else "-linux"
        build = ROOT / ("target/r-session-upstream" + suffix)
        crypto = ROOT / ("target/r-session-mbedtls" + suffix)
        mbed = ROOT / ".standards/mbedtls-3.6.7"
        if (execute(["git", "-C", str(mbed), "rev-parse", "HEAD"]).strip() !=
                "068ff080b369adfac81509f9b57b2afabaf82dc5" or
                execute(["git", "-C", str(mbed), "status", "--porcelain"]).strip() or
                "CMAKE_HOME_DIRECTORY:INTERNAL=" + mbed.as_posix() not in
                (crypto / "CMakeCache.txt").read_text().splitlines()):
            raise RuntimeError("Unexpected mbedTLS source or build")
        execute(["cmake", "--build", str(crypto), "--parallel", "4"])
        extra = ["-DDIRECT_TLS", "-L" + str(crypto / "library"),
                 "-lmbedtls", "-lmbedx509", "-lmbedcrypto"] + (["-lbcrypt"] if windows else [])
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + upstream.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Peer build does not belong to the pinned source checkout")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "4"])
    if sdk is None:
        execute(["cargo", "build", "--locked", "-p", "openiec61850-ffi"])
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    destination = (peer_build or target) / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if windows else ""
    client_name = "upstream_scl_role_client" if args.scl_role else "upstream_status_client"
    server_name = "native_scl_role_server" if args.scl_role else "native_status_server"
    client = destination / (client_name + ("_tls" if args.native_tls else "") + suffix)
    server = destination / (server_name + suffix)
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls"]
    peer_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    capture = [] if args.scl_role else [str(ROOT / "tests/interop/status_wire_capture.c"),
                                         "-Wl,--wrap=Socket_read", "-Wl,--wrap=Socket_write"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(upstream / item) for item in includes]
            + [str(ROOT / "tests/interop" / (client_name + ".c"))] + capture
            + [str(build / "src/libiec61850.a"), str(build / "hal/libhal.a")] + extra + peer_libs + ["-o", str(client)])
    library = target / ("debug/openiec61850_ffi.dll" if windows else "debug/libopeniec61850_ffi.so")
    headers = ROOT / "crates/openiec61850-ffi/include"
    if sdk is not None:
        library = sdk / ("bin/openiec61850_ffi.dll" if windows else "lib/libopeniec61850_ffi.so")
        headers = sdk / "include"
    if installed:
        server = installed[1] / (server_name + suffix)
    else:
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
        if args.independent_role:
            from independent_mms import build_peer
            run(build_peer("role-client"), server, env, 0, 0, "scl-role")
            print("PASS SCL role transitions with upstream and independent clients", flush=True)
        return
    if not args.native_tls:
        run(client, server, env, 0, 0, "files")
    with tempfile.TemporaryDirectory() as tmp:
        credentials(tmp, args.native_tls, args.parallel_crl, args.selective_crl or args.late_crl)
        adapter = Path(tmp) / ("adapter.dll" if windows else "adapter.so")
        if installed:
            adapter = installed[1] / adapter.name
        else:
            execute(["gcc", "-shared", "-fPIC", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                     "-I" + str(headers), str(ROOT / "tests/interop/native_status_server.c"),
                     str(library), "-o", str(adapter)])
        command = [sys.executable, str(ROOT / "tests/interop/status_tls_adapter.py"), str(adapter), tmp]
        if args.paired_files:
            from independent_mms import build_peer
            peer = build_peer("tls-client", ("tls",))
            run(client, command, env, 0, 0, "direct-shared-files", tmp)
            (Path(tmp) / "revocation-active").unlink()
            run(peer, command + ["--file-peer"], env, 0, 0, "direct-shared-files", tmp, independent=True)
            return
        if args.paired_tls:
            from independent_mms import build_peer
            peer = build_peer("tls-client", ("tls",))
            for role in ("client", "observer", "unknown", "missing"):
                mode = "direct-" + role + "-files"
                run(client, command + ["--upstream-peer"], env, 0, 0, mode, tmp)
                run(peer, command + ["--concluded-peer"], env, 0, 0, mode, tmp, independent=True)
            run(peer, command + ["--raw-peer"], dict(env, OPENIEC_TLS_RAW="1"),
                0, 0, "direct-client-files", tmp, independent=True)
            print("PASS paired TLS certificate profiles", flush=True)
            return
        if args.native_tls:
            if args.late_crl:
                run(client, command + ["--late"], env, 0, 0, "direct-select-files", tmp)
            if args.selective_crl:
                run(client, command, env, 0, 0, "direct-select-files", tmp)
            if args.parallel_crl:
                run(client, command, env, 0, 0, "direct-parallel-files", tmp)
            samples = []
            for _ in range(20 if args.crl_series else 1):
                (Path(tmp) / "revocation-active").unlink(missing_ok=True)
                samples.append(run(client, command, env, 0, 0, "direct-shared-files", tmp))
            if args.crl_series:
                delays, counts = zip(*samples)
                print(f"SERIES n=20 min={min(delays):.3f} median={statistics.median(delays):.3f} "
                      f"p95={sorted(delays)[18]:.3f} max={max(delays):.3f} "
                      f"identify={sum(counts)} range={min(counts)}-{max(counts)}", flush=True)
            for role in ("client", "observer", "unknown", "missing"):
                run(client, command, env, 0, 0, "direct-" + role + "-files", tmp)
            return
        for mode in ("tls", "tls-files"):
            run(client, command, env, 0, 0, mode)
    profiles = [(logical, physical, "states") for logical in range(4) for physical in range(4)]
    profiles += [(0, 0, "dynamic"), (0, 0, "deny"), (0, 0, "max-detail")]
    profiles += [(0, 0, mode) for mode in ("callback", "callback-max-detail", "keep", "deny-handler", "invalid-permit",
                                          "reject", "bad-enum", "bad-padding", "oversize", "alias", "lifecycle")]
    profiles += [(0, 0, f"wire-{size}-{unused}") for unused, size in
                 enumerate((1, 2, 126, 127, 128, 254, 255, 256))]
    if args.independent_status:
        from independent_mms import build_peer
        profiles.extend([(0, 0, "wire-16-0"), (0, 0, "wire-17-7")])
        independent = build_peer("status-client")
        for logical, physical, mode in profiles:
            run(independent, server, env, logical, physical, mode, independent=True)
        print(f"PASS independent Status and Identify: {len(profiles)} profiles", flush=True)
    for logical, physical, mode in profiles:
        run(client, server, env, logical, physical, mode)
    print(f"PASS {len(profiles) + 3} native-server profiles; false/true Status then permitted Identify", flush=True)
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


def verify_status_wire(trace, mode="lifecycle"):
    requests = list(wire_messages(trace, "TX"))
    replies = list(wire_messages(trace, "RX"))
    detail_a = bytes.fromhex("04 a0")
    detail_b = bytes.fromhex("05 c3 a0")
    expected = [(2, 1, detail_a), None, (2, 1, detail_a), (1, 3, detail_b),
                None, (1, 3, detail_b), (3, 2, b"")]
    if mode.startswith("wire-"):
        _, size, padding = mode.split("-")
        unused = int(padding)
        bits = bytes([unused]) + bytes(range(1, int(size))) + bytes([256 - (1 << unused)])
        expected = [(0, 0, bits)] * 2
    count = len(expected) + 1
    if len(requests) != count or len(replies) != count or len({req[0] for req in requests}) != count:
        raise ValueError(f"Expected {count - 1} Status exchanges and Identify for {mode}")
    for index, ((invoke, tx, request), (received, rx, response)) in enumerate(zip(requests, replies)):
        if invoke != received or tx != 0xa0:
            raise ValueError(f"Uncorrelated MMS exchange {index}")
        if index == len(expected):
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
    if mode == "lifecycle":
        print("PASS lifecycle wire: original/rollback/replacement/retained/absent localDetail", flush=True)


def run(client, server, env, logical, physical, mode, cwd=ROOT, independent=False):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    arguments = [str(port), str(logical), str(physical), mode]
    command = server if isinstance(server, list) else [str(server)]
    process = subprocess.Popen(command + arguments, cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)
    ready = threading.Event()
    tail = deque(maxlen=100)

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
        capture = not independent and (mode == "lifecycle" or mode.startswith("wire-"))
        peer_env = dict(env, OPENIEC61850_STATUS_WIRE="1") if capture else env
        result = subprocess.run([str(client)] + arguments, cwd=cwd, env=peer_env,
                                capture_output=True, text=True, errors="replace",
                                timeout={"direct-parallel-files": 120, "direct-select-files": 360,
                                         "direct-shared-files": 40}.get(mode, 10), creationflags=FLAGS)
        if result.returncode:
            reader.join(timeout=1)
            raise RuntimeError(f"Peer client exit {result.returncode}, failed {mode} {logical}/{physical}\n" + result.stdout[-6000:] + result.stderr[-6000:] + "".join(tail))
        if mode == "direct-shared-files" and not independent:
            marker = "SHARED TLS upload=1301 verified=1301 revoked=1 interrupted=8388608 absent=97"
            if marker not in result.stdout.splitlines():
                raise RuntimeError("Missing shared TLS checks")
            print(marker, flush=True)
        if mode == "scl-role" and "SCL role refresh and revocation PASS" not in result.stdout.splitlines():
            raise RuntimeError(f"Missing role checks: {client}")
        if independent and ("TLS OK " + mode if mode.startswith("direct-") else "STATUS OK") not in result.stdout.splitlines():
            raise RuntimeError(f"Independent client failed {mode}: {result.stderr}")
        if not independent and mode in ("wire-1-0", "wire-256-7", "tls", "files", "tls-files", "direct-client-files", "direct-observer-files"):
            evidence = [line for line in result.stdout.splitlines() if line.startswith(f"INITIATE {mode} ")]
            if len(evidence) != 1:
                raise RuntimeError("Missing reference MMS association check")
            for line in result.stdout.splitlines():
                if line.startswith(("INITIATE ", "FILE ", "DELETE ", "OPEN ")):
                    print(line, flush=True)
        if capture:
            verify_status_wire(result.stderr, mode)
        if process.wait(timeout=5) != 0:
            raise RuntimeError("Native server exit failed: " + "".join(tail))
        if command[-1] in ("--upstream-peer", "--concluded-peer", "--raw-peer"):
            reader.join(timeout=2)
            for line in tail:
                if line.startswith(("TLS shutdown", "TLS refused")):
                    print(line.strip(), flush=True)
        if mode in ("direct-parallel-files", "direct-select-files"):
            reader.join(timeout=2)
            def records(lines, prefix):
                return [tuple(map(int, line.split()[1:])) for line in lines if line.startswith(prefix)]
            pairs = records(tail, "PAIR ")
            transfers = records(result.stdout.splitlines(), "TRANSFER ")
            selective = mode == "direct-select-files"
            expected = 4 if selective else 20
            if len(pairs) != expected or len(transfers) != expected:
                raise RuntimeError("Incomplete parallel series")
            delays = []
            for i, ((identity, published, active, reads), (client_id, start, end)) in enumerate(zip(pairs, transfers)):
                if not (identity == client_id == i+1 and reads >= 2 and start <= published <= active <= end
                        and pairs[i ^ 1][1:3] == (published, active)):
                    raise RuntimeError("Invalid parallel transfer timeline")
                delays.append((end-published)/1e6)
                print(f"WRITER {identity} reads={reads} client_ms={delays[-1]:.3f}", flush=True)
            if selective:
                if "--late" in command:
                    if records(tail, "FINAL ") != [(i, 2097152) for i in range(1, 5)]:
                        raise RuntimeError("Missing complete reverse transfers before revocation")
                    print("LATE CRL final_blocks=4 bytes_each=2097152", flush=True)
                print("SELECTIVE denied=1,4 absent=97 verified=2,3 bytes_each=2097152", flush=True)
                return
            print(f"PARALLEL n=20 min={min(delays):.3f} median={statistics.median(delays):.3f} "
                  f"p95={sorted(delays)[18]:.3f} max={max(delays):.3f}", flush=True)
        if mode == "direct-shared-files":
            reader.join(timeout=2)
            timeline = [line.strip() for line in tail if line.startswith("CRL TCP ")]
            if len(timeline) != 1:
                raise RuntimeError("Missing network CRL timeline")
            fields = dict(item.split("=") for item in timeline[0].split()[2:])
            if independent:
                print(timeline[0], result.stdout.strip(), flush=True)
                return
            published, denied = int(fields["publish_ns"]), int(fields["denied_ns"])
            lines = result.stdout.splitlines()
            stamp, = [line for line in lines if line.startswith("CLIENT NS ")]
            start, end = map(int, stamp.split()[2:])
            completed = sum(published <= int(line.split()[2]) <= end
                            for line in lines if line.startswith("LOAD NS "))
            if not start <= published <= denied <= end or not completed:
                raise RuntimeError(f"Invalid clocks or no concurrent Identify: {stamp} {timeline}")
            delay = (end - published) / 1e6
            print(f"{timeline[0]} client_ms={delay:.3f} identify={completed}", flush=True)
            return delay, completed
        print(f"PASS {mode} {logical}/{physical}", flush=True)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("TLS/MMS timeout: " + "".join(tail)) from exc
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        reader.join(timeout=2)
        process.stdout.close()


if __name__ == "__main__":
    main()
