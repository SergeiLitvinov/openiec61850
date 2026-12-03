"""Bounded Python/.NET UDP acceptance against the separately built pinned public peer.

Called by run-r-session-peer-test.py --managed after native source/build verification.
The GPL executable and authored test credentials never enter either managed package.
"""
from collections import deque
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import threading

from r_session_managed_vectors import generate

ROOT = Path(__file__).resolve().parents[2]
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
PROFILES = (0, 2, 3, 4, 5, 11)

def execute(arguments, env, timeout=240):
    process = subprocess.run([str(x) for x in arguments], cwd=ROOT, env=env,
        capture_output=True, text=True, errors="replace", timeout=timeout, creationflags=FLAGS)
    if process.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + process.stdout[-8000:] + process.stderr[-8000:])
    return process.stdout

def accept_peer(direction, protocol, profile, code, output, errors):
    """A known refusal closes only its negative observation, never a positive workflow."""
    opposite = "send" if direction == "receive" else "receive"
    positive = f"RSESSION {opposite} {protocol} {profile} PASS"
    if direction == "send" and profile == 11:
        if code != 1 or positive in output or errors.strip().splitlines()[-1:] != ["RSESSION received=0 invalid=0"]:
            raise RuntimeError("Combined-protection result differs from the exact known peer refusal\n" + output + errors)
        return "KNOWN-REFUSAL"
    if code or output.splitlines()[-1:] != [positive] or errors.strip():
        raise RuntimeError("Missing independent positive peer completion\n" + output + errors)
    return "PASS"

class Process:
    def __init__(self, command, env):
        self.process = subprocess.Popen([str(x) for x in command], cwd=ROOT, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1, creationflags=FLAGS)
        self.output, self.errors, self.ready = deque(maxlen=64), deque(maxlen=64), threading.Event()
        def read(stream, lines, readiness=False):
            for line in stream:
                lines.append(line)
                if readiness and line.strip() == "READY": self.ready.set()
        self.readers = [threading.Thread(target=read, args=(self.process.stdout, self.output, True), daemon=True),
                        threading.Thread(target=read, args=(self.process.stderr, self.errors), daemon=True)]
        for reader in self.readers: reader.start()
    def wait_ready(self):
        if not self.ready.wait(8):
            raise RuntimeError("Bounded peer readiness failed\n" + "".join(self.output) + "".join(self.errors))
    def finish(self):
        code = self.process.wait(timeout=10)
        for reader in self.readers:
            reader.join(timeout=2)
            if reader.is_alive(): raise RuntimeError("Peer output did not close after process termination")
        return code, "".join(self.output), "".join(self.errors)
    def close(self):
        if self.process.poll() is None:
            self.process.kill(); self.process.wait(timeout=5)
        for reader in self.readers: reader.join(timeout=2)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr): stream.close()

def exchange(peer, consumer, env, language, direction, protocol, profile, fixtures, library, *, version=2):
    # Reserve distinct ports simultaneously, then let their explicit owners bind them.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
        a.bind(("127.0.0.1", 0)); b.bind(("127.0.0.1", 0))
        local, remote = a.getsockname()[1], b.getsockname()[1]
    managed = Process([*consumer, library, direction, protocol, profile, local, remote, fixtures, 2, version], env)
    native = None
    try:
        managed.wait_ready()
        if direction == "receive":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as foreign:
                foreign.bind(("127.0.0.1", 0))
                if foreign.getsockname()[1] == remote:
                    raise RuntimeError("Foreign test source acquired the reserved upstream port")
                foreign.sendto(b"foreign source", ("127.0.0.1", local))
        opposite = "send" if direction == "receive" else "receive"
        publisher = [sys.executable, ROOT / "tests/interop/r_session_v1_publisher.py",
                     protocol, profile, local, remote, fixtures] if version == 1 else [
                         peer, opposite, protocol, profile,
                         local if direction == "receive" else remote,
                         remote if direction == "receive" else local]
        native = Process(publisher, env)
        if direction == "send":
            native.wait_ready()
            managed.process.stdin.write("GO\n"); managed.process.stdin.flush()
        code, output, errors = managed.finish()
        marker = f"RSESSION-MANAGED {language} {direction} {protocol} {profile} packets=2 PASS"
        if code or errors.strip() or output.splitlines()[-1:] != [marker]:
            raise RuntimeError("Managed peer did not complete its original lifecycle\n" + output + errors)
        if direction == "receive":
            if output.splitlines().count(f"RSESSION-MANAGED POLL {language} packets=2 replay=2 PASS") != 1:
                raise RuntimeError("Missing nonblocking receiver evidence\n" + output)
            if version == 1 and output.splitlines().count(
                    f"RSESSION-MANAGED V1-REFUSALS {language} packets={8 if profile == 0 else 12} PASS") != 1:
                raise RuntimeError("Missing authored V1 refusal evidence\n" + output)
        else:
            policy_result = "refused" if profile == 11 else "accepted"
            if output.splitlines().count(f"RSESSION-MANAGED PREFLIGHT {language} {policy_result} PASS") != 1:
                raise RuntimeError("Missing outgoing profile preflight evidence\n" + output)
        if direction == "send" and profile in (4, 5, 11):
            if output.splitlines().count(f"RSESSION-MANAGED EPOCH {language} reservations=1 PASS") != 1:
                raise RuntimeError("Missing original managed epoch reservation evidence\n" + output)
        outcome = accept_peer(direction, protocol, profile, *native.finish())
        prefix = "MANAGED-RSESSION-V1" if version == 1 else "MANAGED-RSESSION"
        print(f"{prefix} {language} {direction} {protocol} {profile} {outcome}", flush=True)
        return outcome
    finally:
        managed.close()
        if native is not None: native.close()

def run(peer, library, peer_env, *, languages=("python", "dotnet")):
    root = ROOT / "target/managed-r-session"
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="packages-", dir=root) as directory:
        run_packages(peer, library, root, Path(directory), peer_env, languages)


def run_packages(peer, library, root, packages, peer_env, languages):
    env = dict(peer_env)
    env.update(PIP_NO_CACHE_DIR="1", PIP_DISABLE_PIP_VERSION_CHECK="1",
               DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_CLI_HOME=str(root / "dotnet-home"))
    env["PATH"] = str(library.parent) + os.pathsep + env.get("PATH", "")
    execute([sys.executable, "-c", "import setuptools.build_meta"], env)
    consumers = [("python", [sys.executable, ROOT / "tests/interop/managed_r_session_python_peer.py"])]
    if "dotnet" in languages:
        dotnet = Path(env.get("OPENIEC61850_DOTNET", ROOT / "toolchains/dotnet/dotnet.exe"))
        if not dotnet.is_file(): raise RuntimeError("Managed profile requires an explicitly installed .NET 8 SDK")
        config = packages / "offline-nuget.config"
        config.write_text('<configuration><packageSources><clear /></packageSources></configuration>', encoding="utf-8")
        artifacts = packages / "dotnet-artifacts"
        feed = packages / "nuget"
        feed.mkdir()
        env["NUGET_PACKAGES"] = str(packages / "nuget-cache")
        version = "0.0.1-rsession-peer"
        execute([dotnet, "pack", ROOT / "bindings/dotnet/OpenIec61850/OpenIec61850.csproj",
            "-c", "Release", "--artifacts-path", artifacts, "-o", feed,
            f"-p:PackageVersion={version}", f"-p:RestoreConfigFile={config}",
            "-p:TreatWarningsAsErrors=true"], env)
        project = ROOT / "bindings/dotnet/RSessionPeer/RSessionPeer.csproj"
        properties = ["--artifacts-path", artifacts, f"-p:SmokePackageVersion={version}"]
        execute([dotnet, "restore", project, *properties, "--configfile", config, "--source", feed], env)
        execute([dotnet, "build", project, *properties, "-c", "Release",
            "--no-restore", "-p:TreatWarningsAsErrors=true"], env)
        consumers.append(("dotnet", [dotnet, artifacts / "bin/RSessionPeer/release/RSessionPeer.dll"]))
    execute([sys.executable, "-m", "pip", "wheel", ROOT / "bindings/python", "--no-index", "--no-deps",
             "--no-build-isolation", "--wheel-dir", packages / "wheels"], env)
    wheels = list((packages / "wheels").glob("openiec61850-*.whl"))
    if len(wheels) != 1: raise RuntimeError("Expected exactly one freshly built binding wheel")
    installation = packages / "python"
    execute([sys.executable, "-m", "pip", "install", "--no-index", "--no-deps",
             "--target", installation, wheels[0]], env)
    env["PYTHONPATH"] = str(installation)
    execute([sys.executable, "-c", "import openiec61850_r_session as r; from pathlib import Path; "
             f"assert Path(r.__file__).parent == Path({str(installation)!r})"], env)
    fixtures = packages / "vectors"
    generate(library, fixtures)
    results = []
    for language, consumer in consumers:
        for direction in ("receive", "send"):
            for protocol in ("goose", "sv"):
                for profile in PROFILES:
                    results.append(exchange(peer, consumer, env, language, direction, protocol, profile, fixtures, library))
    count = len(consumers)
    if results.count("PASS") != 22 * count or results.count("KNOWN-REFUSAL") != 2 * count:
        raise RuntimeError("Incomplete managed acceptance matrix")
    print(f"MANAGED-RSESSION TOTAL positive={22 * count} known_refusal={2 * count} languages={count} directions=2 protocols=2", flush=True)
    run_v1_ingress(consumers, env, fixtures, library)


def run_v1_ingress(consumers, env, fixtures, library):
    results = [exchange(None, consumer, env, language, "receive", protocol, profile, fixtures, library, version=1)
               for language, consumer in consumers for protocol in ("goose", "sv") for profile in (0, 1, 2, 3, 6, 7, 8)]
    count = 14 * len(consumers)
    if results != ["PASS"] * count:
        raise RuntimeError("Incomplete authored V1 ingress matrix")
    print(f"MANAGED-RSESSION-V1 TOTAL positive={count} authored_publisher=1", flush=True)
