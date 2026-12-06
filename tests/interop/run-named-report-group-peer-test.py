"""Pinned public upstream consumer of actual native grouped RCB/event/history APIs."""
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
MODES = ("m", "a", "b", "p", "m", "c", "m", "g", "m", "b", "r", "c", "a", "b", "c")
CLIENT_PASS = "UPSTREAM GROUP PASS first=3 second=2 frozen=1 stale=1 purge=1 resume=1 isolation=1"
RECOVERY_MODES = ("m", "a", "b", "p", "h", "d", "q", "n", "m", "a", "b", "t", "c")
RECOVERY_PASS = "UPSTREAM RECOVERY PASS first=26 second=26 pressure=1 reconnect=1 frozen=1 order=1 stale=1 offline=1"


class Acceptance:
    """Accept ordered two-way phase barriers and separately emitted wire/native results."""
    def __init__(self, recovery=False):
        self.modes = RECOVERY_MODES if recovery else MODES
        self.expected_client = RECOVERY_PASS if recovery else CLIENT_PASS
        self.native_pattern = (r"NATIVE RECOVERY PASS captures=26/26 replay=26/26 pressure=([1-9][0-9]*) generations=2 stale=1 atomic=1 offline=1 capture_fair=1 capture_atomic=1 logs=24"
                               if recovery else r"NATIVE GROUP PASS writes=3 rejected=1 captures=2/2 delivery=3/2 pressure=([0-9]+) logs=2")
        self.position = 0
        self.pending = None
        self.client_done = False
        self.server_done = False

    @property
    def complete(self):
        return self.client_done and self.server_done

    def observe(self, owner, line):
        if owner == "client" and line.startswith("CLIENT MODE "):
            if self.client_done or self.pending is not None or self.position >= len(self.modes) or line != "CLIENT MODE " + self.modes[self.position]:
                raise ValueError("Unexpected client phase")
            self.pending = self.modes[self.position]
            return "server", self.pending
        if owner == "server" and line.startswith("SERVER MODE "):
            if self.server_done or self.pending is None or line != "SERVER MODE " + self.pending:
                raise ValueError("Unexpected server barrier")
            self.pending = None
            self.position += 1
            return "client", "\n"
        if self.position != len(self.modes) or self.pending is not None:
            raise ValueError("Result preceded complete phase barriers")
        if owner == "client" and line == self.expected_client and not self.client_done:
            self.client_done = True
            return None
        if owner == "server" and not self.server_done:
            match = re.fullmatch(self.native_pattern, line)
            if match:
                self.server_done = True
                return None
        raise ValueError("Unexpected or duplicate result")


def execute(command, timeout=240):
    result = subprocess.run([str(x) for x in command], cwd=ROOT, capture_output=True,
                            text=True, errors="replace", timeout=timeout, creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(result.stdout[-14000:] + result.stderr[-14000:])
    return result.stdout


def supervise(server, client, env, recovery=False, coarse=False, independent=False):
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    events = queue.Queue()
    processes, tails, readers = {}, {}, []

    def start(owner, path):
        child_env = dict(env)
        child_env.pop("OPENIEC_INTEROP_COARSE_CLOCK", None)
        if owner == "server" and coarse:
            child_env["OPENIEC_INTEROP_COARSE_CLOCK"] = "1"
        process = subprocess.Popen([str(path), str(port)] + (["--group"] if independent and owner == "client" else []) + (["--recovery"] if recovery else []), cwd=ROOT, env=child_env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, bufsize=1,
                                   creationflags=FLAGS)
        processes[owner] = process
        tails[owner] = deque(maxlen=30)

        def read():
            for line in process.stdout:
                line = line.rstrip()
                tails[owner].append(line)
                events.put((owner, line))
            events.put((owner, None))

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        readers.append(thread)

    try:
        start("server", server)
        if events.get(timeout=15) != ("server", f"LISTENING {port}"):
            raise RuntimeError("Native listener failed")
        start("client", client)
        acceptance = Acceptance(recovery)
        if independent:
            acceptance.expected_client = acceptance.expected_client.replace("UPSTREAM", "INDEPENDENT")
        while not acceptance.complete:
            owner, line = events.get(timeout=12)
            if line is None:
                if (owner == "client" and acceptance.client_done) or (owner == "server" and acceptance.server_done):
                    continue
                raise RuntimeError(owner + " exited before acceptance")
            print(line, flush=True)
            action = acceptance.observe(owner, line)
            if action:
                destination, message = action
                processes[destination].stdin.write(message)
                processes[destination].stdin.flush()
        for owner, process in processes.items():
            if process.wait(timeout=10) != 0:
                raise RuntimeError(owner + " failed after acceptance")
    except Exception as error:
        raise RuntimeError(str(error) + "\n" + "\n".join(
            owner + ": " + " | ".join(lines) for owner, lines in tails.items())) from error
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
        for reader in readers:
            reader.join(timeout=5)
        for process in processes.values():
            process.stdin.close()
            process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("baseline", "recovery", "recovery-coarse", "all"), default="all")
    parser.add_argument("--paired", action="store_true", help="run the selected profiles with both clients")
    args = parser.parse_args()
    windows = os.name == "nt"
    suffix = ".exe" if windows else ""
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", source, "rev-parse", "HEAD"]).strip() != PIN or execute(["git", "-C", source, "status", "--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty independent comparison checkout")
    build = ROOT / ("target/upstream-report-quiet-build" if windows else "target/upstream-report-quiet-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Wrong independent build identity")
    execute(["cmake", "-S", source, "-B", build, "-DDEBUG_COTP=OFF", "-DDEBUG_ISO_SERVER=OFF"])
    execute(["cmake", "--build", build, "--target", "iec61850", "--parallel", "2"])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    server = destination / ("native_named_report_group_server" + suffix)
    client = destination / ("upstream_named_report_group_client" + suffix)
    library = target / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
    execute(flags + ["-I" + str(ROOT / "crates/openiec61850-ffi/include"), ROOT / "tests/interop/native_named_report_group_server.c", library, *(["-lws2_32"] if windows else []), "-o", server])
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(flags + ["-I" + str(build / "config")] + ["-I" + str(source / item) for item in includes]
            + [ROOT / "tests/interop/upstream_named_report_group_client.c", build / "src/libiec61850.a", build / "hal/libhal.a", *(["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]), "-o", client])
    for label, path in (("PEER " + PIN, client), ("NATIVE", server), ("LIBRARY", library)):
        print(label + " SHA256 " + hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)
    env = dict(os.environ, LD_LIBRARY_PATH=str(library.parent), PATH=str(library.parent) + os.pathsep + os.environ.get("PATH", ""))
    peers = [(client, False)]
    if args.paired:
        from independent_mms import build_peer
        peers.append((build_peer("publication-client"), True))
    profiles = ("baseline", "recovery", "recovery-coarse") if args.profile == "all" else (args.profile,)
    for peer, independent in peers:
        for profile in profiles:
            print("PROFILE " + profile, flush=True)
            supervise(server, peer, env, profile != "baseline", profile == "recovery-coarse", independent)


if __name__ == "__main__":
    main()
