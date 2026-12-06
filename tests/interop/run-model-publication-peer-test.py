"""Actual C arena publication observed by the separately linked pinned upstream client."""
from collections import deque
from pathlib import Path
import hashlib
import os
import queue
import re
import socket
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


class BranchDefinition:
    """Replace upstream placeholders with authored two-branch AlternateAccess."""
    def __init__(self):
        self.replacements = set()

    def reply(self, _frame):
        return None

    def server_reply(self, frame):
        return frame

    def forward_request(self, frame):
        from discovery_mutation_proxy import confirmed, field, fields, packet

        if b"LLN0$branch" not in frame:
            return frame
        request = confirmed(frame)
        if request is None or request[1][0] != 0xab:
            return frame
        name, members = fields(request[1][1])
        [(member_tag, member)] = fields(members[1])
        variable, selection = fields(member)
        _, (_, list_name) = fields(name[1])
        branch_indices = {b"LLN0$branch": (2, 0), b"LLN0$branchOverlap": (2, 2)}
        if (list_name not in branch_indices or list_name in self.replacements
                or member_tag != 0x30 or selection != (0xa5, b"\x82\x01\x02")):
            raise ValueError("unexpected upstream branch placeholder")
        indices = branch_indices[list_name]
        branches = b"".join(field(0xa5, field(0x80, label) + field(0x82, bytes((index,))))
                            for label, index in zip((b"last", b"first"), indices))
        replaced = field(member_tag, field(*variable) + field(0xa5, branches))
        self.replacements.add(list_name)
        return packet(field(0xa0, field(*request[0])
                            + field(0xab, field(*name) + field(members[0], replaced))))


def execute(arguments, timeout=240):
    result = subprocess.run(arguments, cwd=ROOT, capture_output=True, text=True,
                            errors="replace", timeout=timeout, creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-8000:]
                           + result.stderr[-8000:])
    return result.stdout


class Acceptance:
    peer = "UPSTREAM"
    """Only release a paused peer after its exact next original model was committed."""
    def __init__(self):
        self.phase = 0
        self.pending = None
        self.publications = 0
        self.server_done = False
        self.complete = False

    def observe(self, owner, line):
        client = re.fullmatch(r"CLIENT PHASE ([1-4]) PASS domains=([12]) variables=([23])", line)
        publication = re.fullmatch(r"SERVER PUBLISHED generation=([2-4]) rows=([23]) dataset_generation=(\d+)", line)
        branches = self.peer == "INDEPENDENT BRANCH"
        if branches:
            client = re.fullmatch(r"CLIENT BRANCH ([1-4]) PASS", line)
        if owner == "client" and client:
            phase = int(client[1])
            if phase != self.phase + 1 or self.pending is not None or self.server_done:
                raise RuntimeError("Unexpected client phase " + line)
            if not branches and (int(client[2]) != (2 if phase == 4 else 1)
                                 or int(client[3]) != (3 if phase <= 2 else 2)):
                raise RuntimeError("Unexpected client observation " + line)
            self.phase = phase
            if phase == 4:
                return "server", "x"
            self.pending = phase + 1
            return "server", str(self.pending)
        if owner == "server" and publication:
            generation, rows, definition = map(int, publication.groups())
            if (generation != self.pending or generation != self.phase + 1 or definition != 1
                    or rows != (3 if generation in (2, 4) else 2)):
                raise RuntimeError("Unexpected server publication " + line)
            self.publications += 1
            self.pending = None
            return "client", "\n"
        if owner == "server" and re.fullmatch(r"NATIVE PUBLICATION PASS connections=1 publications=3 requests=\d+", line):
            if self.phase != 4 or self.pending is not None or self.publications != 3 or self.server_done:
                raise RuntimeError("Premature server completion")
            self.server_done = True
            return "client", "\n"
        if owner == "client" and line == self.peer + " PUBLICATION PASS connections=1 phases=4":
            if not self.server_done or self.phase != 4 or self.complete:
                raise RuntimeError("Premature client completion")
            self.complete = True
        else:
            raise RuntimeError(f"Unexpected {owner} output: {line}")
        return None


def supervise(server_path, client_path, env, *, default_selection=False, independent=False, branches=False):
    from discovery_mutation_proxy import ChangingDiscoveryProxy

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    events = queue.Queue(maxsize=128)
    processes, readers = {}, []
    tails = {owner: deque(maxlen=64) for owner in ("server", "client")}

    def start(owner, path, endpoint):
        arguments = [str(path), str(endpoint)]
        if branches and owner == "client":
            arguments.append("--branches")
        if default_selection:
            arguments.append("--default-selection")
        process = subprocess.Popen(arguments, cwd=ROOT, env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                   errors="replace", bufsize=1, creationflags=FLAGS)
        processes[owner] = process

        def read():
            for line in process.stdout:
                line = line.rstrip()
                tails[owner].append(line)
                events.put((owner, line), timeout=5)
            events.put((owner, None), timeout=5)

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        readers.append(thread)

    try:
        start("server", server_path, port)
        if events.get(timeout=15) != ("server", f"LISTENING {port}"):
            raise RuntimeError("Comparison listener failed")
        branch = BranchDefinition()
        acceptance = Acceptance()
        if independent:
            acceptance.peer = "INDEPENDENT BRANCH" if branches else "INDEPENDENT"
            start("client", client_path, port)
        else:
            proxy = ChangingDiscoveryProxy(port, oracle=branch)
            proxy.__enter__()
            start("client", client_path, proxy.port)
        while not acceptance.complete:
            owner, line = events.get(timeout=20)
            if line is None:
                if owner == "server" and acceptance.server_done:
                    continue
                raise RuntimeError(f"{owner} exited before acceptance")
            print(line, flush=True)
            action = acceptance.observe(owner, line)
            if action:
                destination, message = action
                if acceptance.server_done:
                    if processes["server"].wait(timeout=10) != 0:
                        raise RuntimeError("Native server failed after publication")
                processes[destination].stdin.write(message)
                processes[destination].stdin.flush()
        for owner, process in processes.items():
            if process.wait(timeout=10) != 0:
                raise RuntimeError(owner + " failed after acceptance")
        expected = {b"LLN0$branch"}
        if not default_selection:
            expected.add(b"LLN0$branchOverlap")
        if not independent and branch.replacements != expected:
            raise RuntimeError("Missing authored branch definitions")
    except Exception as error:
        raise RuntimeError(str(error) + "\n" + "\n".join(
            f"{owner}: " + " | ".join(list(lines)) for owner, lines in tails.items())) from error
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
        for thread in readers:
            thread.join(timeout=5)
        for process in processes.values():
            process.stdin.close()
            process.stdout.close()
        if "proxy" in locals():
            proxy.__exit__(*sys.exc_info())


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paired", action="store_true")
    args = parser.parse_args()
    windows = os.name == "nt"
    suffix = ".exe" if windows else ""
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected comparison revision")
    if execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    build = ROOT / ("target/upstream-report-quiet-build" if windows else "target/upstream-report-quiet-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Comparison build has the wrong source identity")
    # Keep protocol diagnostics off the supervisor's strict acceptance channel.
    execute(["cmake", "-S", str(source), "-B", str(build),
             "-DDEBUG_COTP=OFF", "-DDEBUG_ISO_SERVER=OFF"])
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    server = destination / ("native_model_publication_server" + suffix)
    client = destination / ("upstream_model_publication_client" + suffix)
    library = target / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
    execute(flags + ["-I" + str(ROOT / "crates/openiec61850-ffi/include"),
                     str(ROOT / "tests/interop/native_model_publication_server.c"), str(library),
                     *(["-lws2_32"] if windows else []), "-o", str(server)])
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(flags + ["-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_model_publication_client.c"),
               str(build / "src/libiec61850.a"), str(build / "hal/libhal.a"),
               *(["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]), "-o", str(client)])
    for label, path in (("PEER " + PIN, client), ("NATIVE", server), ("LIBRARY", library)):
        print(f"{label} SHA256 {hashlib.sha256(path.read_bytes()).hexdigest()}", flush=True)
    env = dict(os.environ, LD_LIBRARY_PATH=str(library.parent), PATH=str(library.parent) + os.pathsep + os.environ.get("PATH", ""))
    supervise(server, client, env)
    supervise(server, client, env, default_selection=True)
    if args.paired:
        from independent_mms import build_peer
        peer = build_peer("publication-client")
        for default in (False, True):
            for branches in (False, True):
                supervise(server, peer, env, default_selection=default, independent=True, branches=branches)
    print("PASS opt-in and default AlternateAccess write policies", flush=True)


if __name__ == "__main__":
    main()
