# SPDX-License-Identifier: MIT OR Apache-2.0
import json
import platform
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def build_peer(name, features=()):
    system = platform.system().lower()
    source = ROOT / "target/r13-peers/csp0924"
    git = ["git", "-c", "core.filemode=false", "-c", "core.autocrlf=true", "-C", str(source)]
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    if revision != "824e96eac2b5aa49061e407d39c67321a9adfc86" or subprocess.check_output(
        [*git, "status", "--porcelain"]
    ):
        raise RuntimeError("expected a clean pinned csp0924/iec61850-rust checkout")
    manifest = ROOT / "tests/interop/conclude-retry-client/Cargo.toml"
    build = subprocess.check_output(
        ["cargo", "build", "--locked", "--bin", name, *(["--features", ",".join(features)] if features else []), "--manifest-path", manifest,
         "--target-dir", ROOT / "target" / ("conclude-retry-" + system),
         "--message-format=json"], cwd=ROOT, text=True)
    executable, = [a["executable"] for a in map(json.loads, build.splitlines())
                     if a.get("executable") and a["target"]["name"] == name]
    return executable
