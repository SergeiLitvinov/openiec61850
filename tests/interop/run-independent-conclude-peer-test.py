"""Exercise terminal and retry-capable public MMS clients after a constructed refusal."""
import hashlib
import json
from pathlib import Path
import platform
import queue
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]


def main():
    system = platform.system().lower()
    peer = ROOT / "target/r13-peers" / ("otfabric-" + system + (".exe" if system == "windows" else ""))
    print("otfabric", system, hashlib.sha256(peer.read_bytes()).hexdigest(), flush=True)
    build = subprocess.check_output(
        ["cargo", "build", "--locked", "--offline", "-p", "openiec61850-server",
         "--example", "scl_conclude_server", "--message-format=json"], cwd=ROOT, text=True)
    server, = [a["executable"] for a in map(json.loads, build.splitlines())
               if a.get("executable") and a["target"]["name"] == "scl_conclude_server"]
    source = ROOT / "target/r13-peers/csp0924"
    git = ["git", "-c", "core.filemode=false", "-c", "core.autocrlf=true", "-C", str(source)]
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    if revision != "824e96eac2b5aa49061e407d39c67321a9adfc86" or subprocess.check_output(
        [*git, "status", "--porcelain"]
    ):
        raise RuntimeError("expected a clean pinned csp0924/iec61850-rust checkout")
    manifest = ROOT / "tests/interop/conclude-retry-client/Cargo.toml"
    build = subprocess.check_output(
        ["cargo", "build", "--locked", "--manifest-path", manifest,
         "--target-dir", ROOT / "target" / ("conclude-retry-" + system),
         "--message-format=json"], cwd=ROOT, text=True)
    retry_client, = [a["executable"] for a in map(json.loads, build.splitlines())
                     if a.get("executable") and a["target"]["name"] == "conclude-retry-client"]
    print("csp0924", revision, system, flush=True)
    run_profile(server, [peer, "--conclude"], retry=False)
    run_profile(server, [retry_client], retry=True)


def run_profile(server, client, retry):
    with subprocess.Popen([server, "127.0.0.1:0"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as proc:
        try:
            ready = queue.Queue()
            threading.Thread(target=lambda: ready.put(proc.stdout.readline().strip()), daemon=True).start()
            line = ready.get(timeout=10)
            label, address = line.split()
            if label != "LISTENING" or not address.startswith("127.0.0.1:"):
                raise RuntimeError(line)
            subprocess.run([*client, address], check=True, timeout=15)
            output, _ = proc.communicate(timeout=10)
            print(output, end="")
            if any(output.count(marker) != 1 for marker in
                   ("ACCEPTED ServerConnectionId", "ASSOCIATED ServerConnectionId", "MMS CONCLUDE REFUSED:")):
                raise RuntimeError("expected exactly one association and one refusal")
            if retry:
                if proc.returncode or "MMS CONCLUDED" not in output or "released and drained" not in output:
                    raise RuntimeError("second Conclude did not lead to graceful release")
            elif (proc.returncode != 1
                    or "completed 0" not in output or "PeerAbort { source: User, diagnostic: None }" not in output):
                raise RuntimeError("expected one refusal and peer disconnect without graceful release")
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    main()
