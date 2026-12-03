"""Bounded public-wire LCB lifecycle comparison against a separately built pinned upstream."""
from collections import deque
from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import socket
import select
import re
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


class LostWriteAck:
    """Bounded TPKT/COTP-only fault gate, no MMS rewriting or second protocol engine.

    The fixed fixture sends association, initial packed Read, then configuration Write.
    Count complete COTP TSDUs, forward the Write, then drop its actual server response.
    Independent server counters must also prove exactly four attempted member writes.
    """
    def __init__(self, target, hold=False):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(5)
        self.port = self.listener.getsockname()[1]
        self.target = target
        self.messages = 0
        self.dropped = False
        self.error = None
        self.hold = hold
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            with self.listener:
                client, _ = self.listener.accept()
            with client, socket.create_connection(("127.0.0.1", self.target), timeout=5) as peer:
                client.settimeout(5)
                pending = {client: bytearray(), peer: bytearray()}
                while True:
                    ready, _, _ = select.select([client, peer], [], [], 5)
                    if not ready:
                        raise RuntimeError("Fault gate idle deadline")
                    for source in ready:
                        data = source.recv(4096)
                        if not data:
                            raise RuntimeError("Peer closed before the intended lost Write ACK")
                        packet = pending[source]
                        packet.extend(data)
                        if len(packet) > 65536:
                            raise RuntimeError("Fault gate byte quota")
                        while len(packet) >= 4:
                            size = int.from_bytes(packet[2:4], "big")
                            if packet[:2] != b"\x03\x00" or not 7 <= size <= 16384:
                                raise RuntimeError("Unexpected fixed-fixture TPKT")
                            if len(packet) < size:
                                break
                            frame = bytes(packet[:size])
                            del packet[:size]
                            data_tpdu = frame[4] == 2 and frame[5] == 0xf0
                            if source is client and data_tpdu and frame[6] & 0x80:
                                self.messages += 1
                            if source is peer and self.messages == 3 and data_tpdu:
                                self.dropped = True
                                if self.hold:
                                    if client.recv(1):
                                        raise RuntimeError("A cancelled owned client transmitted extra bytes")
                                return
                            (peer if source is client else client).sendall(frame)
        except Exception as error:
            self.error = error

    def finish(self):
        self.thread.join(timeout=7)
        if self.thread.is_alive() or self.error or not self.dropped or self.messages != 3:
            raise RuntimeError(f"Incomplete lost-ACK gate: messages={self.messages} dropped={self.dropped} error={self.error}")


def execute(command, env=None):
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True,
                            errors="replace", creationflags=FLAGS, timeout=180)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, command)) + "\n" + result.stdout[-7000:] + result.stderr[-7000:])
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-journal-only", action="store_true",
                        help="Run only owned polling live journal/source-evidence acceptance")
    args = parser.parse_args()
    if sys.platform not in ("win32", "linux"):
        raise RuntimeError("This supervisor requires Windows GNU or Linux")
    windows = os.name == "nt"
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    suffix = ".exe" if windows else ""
    source = ROOT / ".standards/upstream/libiec61850"
    git = ["git"]
    if not windows and source.as_posix().startswith("/mnt/c/"):
        git.extend(["-c", "core.filemode=false", "-c", "core.autocrlf=true"])
    git.extend(["-C", str(source)])
    if subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != PIN:
        raise RuntimeError("Unexpected comparison peer revision")
    if subprocess.check_output([*git, "status", "--porcelain"]):
        raise RuntimeError("Comparison peer checkout must be clean")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Peer build has the wrong source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / ("upstream_lcb_server" + suffix)
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / part) for part in includes]
            + [str(ROOT / "tests/interop/upstream_lcb_server.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a")] + (["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]) + ["-o", str(peer)])
    print(f"PEER {PIN} SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    rust_tests = ("lcb_peer",) if args.live_journal_only else ("caller_lcb", "lcb_peer")
    if not args.live_journal_only:
        execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    # Compile before starting peers/accept deadlines, including on an empty target directory.
    built = execute(["cargo", "test", "--locked", "--offline", "-p", "openiec61850-mms", "--all-features",
                     "--no-run", "--message-format=json"]
                    + [argument for name in rust_tests for argument in ("--test", name)])
    tests = {}
    for line in built.splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item.get("executable")
                and "test" in item["target"]["kind"]):
            tests[item["target"]["name"]] = Path(item["executable"]).resolve(strict=True)
    if tests.keys() != set(rust_tests):
        raise RuntimeError("Missing exact compiled Rust consumer artifacts")
    for label, artifact in tests.items():
        print(f"RUST {label} SHA256 {hashlib.sha256(artifact.read_bytes()).hexdigest()}", flush=True)
    if args.live_journal_only:
        for binding in ("owned", "blocking", "async"):
            run(peer, "typed-live-journal", binding, tests=tests)
        print("PASS 3 pinned live-journal profiles", flush=True)
        return
    native = destination / ("native_lcb_client" + suffix)
    library = target / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
             str(ROOT / "tests/interop/native_lcb_client.c"), str(library)] + (["-lws2_32"] if windows else []) + ["-o", str(native)])
    print(f"NATIVE SHA256 {hashlib.sha256(native.read_bytes()).hexdigest()}", flush=True)
    native_owned = destination / ("native_owned_lcb_client" + suffix)
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DOPENIEC_MANAGED_CLIENT",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
             str(ROOT / "tests/interop/native_lcb_client.c"), str(library)] + (["-lws2_32"] if windows else []) + ["-o", str(native_owned)])
    print(f"NATIVE OWNED SHA256 {hashlib.sha256(native_owned.read_bytes()).hexdigest()}", flush=True)
    print(f"LIBRARY SHA256 {hashlib.sha256(library.read_bytes()).hexdigest()}", flush=True)
    for mode in ("normal", "reconnect", "rebind", "independent"):
        run(peer, mode, tests=tests)
    for mode in ("typed-normal", "typed-enabled", "typed-deny-core", "typed-deny-optional",
                 "typed-deny-period", "typed-empty", "typed-source", "typed-cancel",
                 "typed-deadline", "typed-loss", "typed-cancel-after-send"):
        for binding in ("rust", "native", "native-owned", "owned", "blocking", "async"):
            run(peer, mode, binding, native_owned if binding=="native-owned" else native, tests)
    for mode in ("typed-source-after-receive", "typed-cancel-token", "typed-live-journal",
                 "typed-edition-one", "typed-edition-two", "typed-two-clients", "typed-enable-race"):
        for binding in ("owned", "blocking", "async"):
            run(peer, mode, binding, native, tests)
    print("PASS 91 pinned LCB profiles: 4 legacy + 11 caller Rust + 11 C + 11 managed C + 18 owned polling + 18 blocking + 18 async", flush=True)


def run(peer, mode, binding="legacy", native=None, tests=None):
    print(f"PROFILE binding={binding} mode={mode}", flush=True)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    command = [str(peer), str(port)] + ([mode] if binding != "legacy" else [])
    process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)
    tail = deque(maxlen=40)
    ready = threading.Event()

    def drain():
        for line in process.stdout:
            tail.append(line.decode(errors="replace"))
            if line.startswith(b"LISTENING "):
                ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    gate = None
    try:
        if not ready.wait(5):
            raise RuntimeError("Peer readiness failure: " + "".join(tail))
        if mode == "typed-loss":
            gate = LostWriteAck(port)
        elif mode == "typed-cancel-after-send" and binding in ("owned", "blocking", "async"):
            gate = LostWriteAck(port, hold=True)
        client_port = gate.port if gate else port
        env = dict(os.environ, OPENIEC61850_LCB_PEER=f"127.0.0.1:{client_port}", OPENIEC61850_LCB_MODE=mode)
        env["OPENIEC61850_LCB_BINDING"] = binding
        if binding == "legacy":
            output = execute([str(tests["lcb_peer"]), "pinned_upstream_lcb_lifecycle", "--ignored", "--nocapture"], env)
        elif binding == "rust":
            output = execute([str(tests["caller_lcb"]), "pinned_upstream_typed_lcb", "--ignored", "--nocapture"], env)
            if f"RUST TYPED LCB PASS mode={mode} original=1 continuity=unknown" not in output or "1 passed; 0 failed; 0 ignored" not in output:
                raise RuntimeError("Missing original typed Rust workflow acceptance\n" + output[-7000:])
        elif binding in ("owned", "blocking", "async"):
            output = execute([str(tests["lcb_peer"]), "pinned_upstream_owned_lcb", "--ignored", "--nocapture"], env)
            if (f"OWNED TYPED LCB PASS binding={binding} mode={mode} original=1 continuity=unknown" not in output
                    or "1 passed; 0 failed; 0 ignored" not in output):
                raise RuntimeError("Missing owned original-association acceptance\n" + output[-7000:])
        else:
            loader = "PATH" if os.name == "nt" else "LD_LIBRARY_PATH"
            env[loader] = str(native.parent.parent / "debug") + os.pathsep + env.get(loader, "")
            output = execute([str(native), str(client_port), mode], env)
            if output.strip() != f"NATIVE TYPED LCB PASS mode={mode} original=1 continuity=unknown":
                raise RuntimeError("Missing original typed C workflow acceptance\n" + output[-7000:])
        print(output, flush=True)
    finally:
        try:
            process.stdin.write(b"\n")
            process.stdin.flush()
            process.wait(timeout=5)
        except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
            process.kill()
            process.wait(timeout=5)
        reader.join(timeout=1)
        process.stdin.close()
        process.stdout.close()
        if gate:
            gate.finish()
    if process.returncode:
        raise RuntimeError("Peer teardown failed: " + "".join(tail))
    if binding != "legacy":
        lines = [line.strip() for line in tail if line.startswith(f"PEER TYPED LCB mode={mode} ")]
        if len(lines) != 1:
            raise RuntimeError("Missing actual upstream access accounting: " + "".join(tail))
        counts = re.fullmatch(rf"PEER TYPED LCB mode={re.escape(mode)} reads=(\d+) writes=(\d+) denied=(\d+)", lines[0])
        expected = {
            "typed-normal": (36, 6, 0), "typed-enabled": (45, 7, 0),
            "typed-deny-core": (9, 0, 1), "typed-deny-optional": (36, 6, 4),
            "typed-deny-period": (9, 4, 1), "typed-empty": (36, 6, 0),
            "typed-source": (9, 0, 0), "typed-cancel": (9, 0, 0), "typed-deadline": (9, 0, 0),
            "typed-loss": (9, 4, 0), "typed-cancel-after-send": (9, 4, 0),
            "typed-source-after-receive": (9, 4, 0), "typed-cancel-token": (9, 0, 0), "typed-live-journal": (45, 6, 0),
            "typed-edition-one": (36, 6, 0), "typed-edition-two": (36, 6, 0),
            "typed-two-clients": (54, 6, 0),
            "typed-enable-race": (54, 10, 0),
        }[mode]
        if not counts or tuple(map(int, counts.groups())) != expected:
            raise RuntimeError("Unexpected independent service counts/no-replay accounting: " + lines[0])
        print(lines[0], flush=True)
        edition = 0 if mode=="typed-edition-one" else 1 if mode=="typed-edition-two" else 2
        if [line.strip() for line in tail if line.startswith("PEER LCB EDITION ")] != [f"PEER LCB EDITION mode={mode} edition={edition}"]:
            raise RuntimeError("Missing explicitly selected peer edition: " + "".join(tail))
        if mode=="typed-two-clients" and f"MULTI LCB PASS binding={binding} clients=2 shared_enable=1 engineering_unchanged=1" not in output:
            raise RuntimeError("Missing independent original-association visibility")
        if mode=="typed-enable-race" and f"RACE LCB PASS binding={binding} clients=2 rejected=4 replay=0" not in output:
            raise RuntimeError("Missing refused stale-state configuration/no-replay accounting")
        if mode=="typed-live-journal":
            live=[line.strip() for line in tail if line.startswith("PEER LIVE LCB ")]
            if len(live)!=1:
                raise RuntimeError("Missing actual live storage accounting")
            match=re.fullmatch(r"PEER LIVE LCB inputs=(\d+) added=(\d+) rows=(\d+) evicted=(\d+) retained=(\d+) errors=(\d+) other=(\d+)",live[0])
            if not match:
                raise RuntimeError("Malformed live storage accounting")
            inputs,added,rows,evicted,retained,errors,other=map(int,match.groups())
            if inputs!=10 or added<8 or rows!=added or evicted!=added-3 or retained!=3 or errors or other:
                raise RuntimeError("Unexpected actual logging/retention ownership: "+live[0])
            if f"LIVE JOURNAL PASS binding={binding} changes=8 retained=3 exclusive_tail=2 equal=0 disabled=0" not in output:
                raise RuntimeError("Missing client journal/metadata/continuation acceptance")
            if f"LIVE JOURNAL RECONNECT PASS binding={binding} exclusive_tail=2 empty_tail=0 evicted_tail=0" not in output:
                raise RuntimeError("Missing cursor checks on a fresh TCP association")
            if binding == "owned":
                if "LIVE JOURNAL ENTRY START LIMIT PASS reason=0 association_ready=true exclusive_tail=2" not in output:
                    raise RuntimeError("Missing EntryID start refusal and same-association cursor follow-up")
                if "LIVE JOURNAL REVERSE LIMIT PASS confirmed_reject=true association_ready=true" not in output:
                    raise RuntimeError("Missing pinned peer reverse-count rejection")
                if "LIVE JOURNAL SELECTOR LIMITS PASS range_repeats_cursor=true filter_unusable=true" not in output:
                    raise RuntimeError("Missing pinned peer selector behavior")
                if "LIVE JOURNAL NO PROGRESS PASS pdu=128 requests=1 accepted=0" not in output:
                    raise RuntimeError("Missing bounded refusal of a no-progress journal page")
                if "LIVE JOURNAL INTERRUPT PASS accepted_prefix=true qualified_history=false" not in output:
                    raise RuntimeError("Missing retained-prefix refusal after TCP interruption")
                for empty in (0, 1):
                    if f"LOG HISTORY WIRE UNVERIFIABLE empty={empty}" not in output:
                        raise RuntimeError("Missing conservative original-wire history assessment")
                print("LOG HISTORY PEER PASS nonempty=unverifiable empty=unverifiable", flush=True)
            print(live[0],flush=True)


if __name__ == "__main__":
    main()
