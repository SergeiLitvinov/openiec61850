"""Repeat unsigned release generators in separate clean checkouts of one commit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reproduce(revision, output):
    commit = subprocess.check_output(["git", "rev-parse", "--verify", revision + "^{commit}"], cwd=ROOT, text=True).strip()
    epoch = subprocess.check_output(["git", "show", "-s", "--format=%ct", commit], cwd=ROOT, text=True).strip()
    target = "x86_64-pc-windows-gnu" if os.name == "nt" else "x86_64-unknown-linux-gnu"
    bundle = f"open-libiec61850-snapshot-{commit[:12]}"
    env = dict(os.environ, SOURCE_DATE_EPOCH=epoch, GIT_ATTR_NOSYSTEM="1",
               CC="gcc", LC_ALL="C")
    output.mkdir(parents=True, exist_ok=False)
    for label in ("first", "second"):
        dest = output / label
        dest.mkdir()
        with tempfile.TemporaryDirectory(prefix="r72-gen-") as temp:
            src = Path(temp) / label
            def run(*args, **kwargs):
                return subprocess.run(args, cwd=src, env=env, check=True, **kwargs)
            subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout", ROOT, src], check=True)
            run("git", "-c", "core.autocrlf=false", "checkout", "-q", "--detach", commit)
            raw = Path(temp) / "source.tar"
            run("git", "-c", "core.attributesFile=" + os.devnull, "-c", "core.autocrlf=false",
                "-c", "tar.umask=0002", "archive", "--format=tar", "--prefix=" + bundle + "/",
                "--output=" + str(raw), commit)
            archive = dest / "source.tar.gz"
            with archive.open("wb") as stream:
                run("gzip", "-n", "-9", "-c", raw, stdout=stream)
            run(sys.executable, TOOLS / "check-release-source.py", archive, bundle, "--commit", commit)
            hdr = Path(temp) / "openiec61850.h"
            run("cbindgen", "--lockfile", "Cargo.lock", "--config", "crates/openiec61850-ffi/cbindgen.toml",
                "--crate", "openiec61850-ffi", "--output", hdr)
            if hdr.read_bytes() != (src / "crates/openiec61850-ffi/include/openiec61850.h").read_bytes():
                raise ValueError("Generated C header differs from committed header")
            (dest / hdr.name).write_bytes(hdr.read_bytes())
            run("cargo", "build", "--release", "--locked", "--all-features", "--target", target,
                "-p", "openiec61850-scl", "--bin", "scl-tool", "--target-dir", "target")
            generator = src / "target" / target / "release" / ("scl-tool.exe" if os.name == "nt" else "scl-tool")
            result = run(sys.executable, src / "tools/release-scl-model-digests.py", generator, stdout=subprocess.PIPE)
            (dest / "scl-model-digests.json").write_bytes(result.stdout.replace(b"\r\n", b"\n"))
            meta = Path(temp) / "cargo.json"
            with meta.open("wb") as stream:
                run("cargo", "metadata", "--format-version", "1", "--locked", "--all-features",
                    "--filter-platform", target, stdout=stream)
            run("cargo", "cyclonedx", "--format", "json", "--describe", "crate", "--all-features",
                "--target", target, "--target-in-filename", "--spec-version", "1.5")
            sboms = dest / "rust-sboms.tar.gz"
            run(sys.executable, TOOLS / "pack-release-rust-sboms.py", meta, target, epoch, sboms)
            run(sys.executable, TOOLS / "check-release-rust-sboms.py", sboms, meta, target)
            run("git", "diff", "--exit-code", "--", "Cargo.lock")
        sums = "".join(f"{digest(p)}  {p.name}\n" for p in sorted(dest.iterdir()))
        (dest / "SHA256SUMS").write_bytes(sums.encode())
    if (output / "first/SHA256SUMS").read_bytes() != (output / "second/SHA256SUMS").read_bytes():
        raise ValueError(f"Generated outputs differ; compare SHA256SUMS in {output}")
    print(f"{target} {commit}\n{sums}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("output", type=Path)
    parser.add_argument("--sdk", type=Path, help="Also scan the two corresponding reproduced SDK archives")
    parser.add_argument("--compare", type=Path, help="Compare portable outputs with the other native platform")
    args = parser.parse_args()
    reproduce(args.revision, args.output.resolve())
    if args.sdk:
        runpy.run_path(str(TOOLS / "check-generated-release-evidence.py"))["check"](
            args.sdk.resolve(), args.output.resolve())
    if args.compare:
        for name in ("source.tar.gz", "openiec61850.h", "scl-model-digests.json"):
            if digest(args.output / "first" / name) != digest(args.compare / "first" / name):
                raise ValueError(f"Cross-platform output differs: {name}")
