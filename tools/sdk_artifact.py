"""Bind GNU SDK peer acceptance to the complete downloaded Actions artifact."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

PLATFORMS = {"Linux": ("x86_64-unknown-linux-gnu", "linux-gnu.tar.gz"),
             "Windows": ("x86_64-pc-windows-gnu", "windows-gnu.zip")}
PEERS = Path(__file__).resolve().parents[1] / "tests/interop/run-installed-ied.py"
MAX_MEMBERS = 4096
MAX_PAYLOAD = 512 * 1024 * 1024


def check_contents(archive, bundle, manifests):
    """Compare logical archive members with both installations without extracting."""
    if (not isinstance(manifests, list) or len(manifests) != 2
            or not isinstance(manifests[0], dict) or not manifests[0]
            or len(manifests[0]) > MAX_MEMBERS or manifests[0] != manifests[1]):
        raise ValueError("expected two identical installation manifests")
    files = {bundle + "/" + path: sha for path, sha in manifests[0].items()}
    dirs = set()
    for name in files:
        parts = name.split("/")
        if len(name) > 1024 or len(parts) > 32:
            raise ValueError("SDK path too long")
        for part in parts:
            if (not re.fullmatch(r"[A-Za-z0-9_.+-]{1,255}", part) or part.endswith(".")
                    or re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]",
                                    part.split(".")[0].upper())):
                raise ValueError(f"unsafe SDK path: {name}")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    names = [*files, *dirs]
    if len(names) > MAX_MEMBERS or len({n.lower() for n in names}) != len(names):
        raise ValueError("excessive or conflicting SDK paths")
    remaining = MAX_PAYLOAD

    def member(name, directory, size, opener, entry):
        nonlocal remaining
        if directory:
            name = name.removesuffix("/")
            if size or name not in dirs:
                raise ValueError(f"unexpected SDK directory: {name}")
            dirs.remove(name)
            return
        if name not in files or not 0 <= size <= remaining:
            raise ValueError(f"unexpected or oversized SDK file: {name}")
        remaining -= size
        h = hashlib.sha256()
        with opener(entry) as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                size -= len(block)
                if size < 0:
                    raise ValueError(name)
                h.update(block)
        if size or h.hexdigest() != files.pop(name):
            raise ValueError(f"SDK file differs from installation: {name}")

    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as z:
            for item in z.infolist():
                kind = stat.S_IFMT(item.external_attr >> 16)
                if (item.orig_filename != item.filename
                        or kind not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)):
                    raise ValueError("invalid ZIP member")
                member(item.filename, item.is_dir(), item.file_size, z.open, item)
    else:
        with tarfile.open(archive, "r|gz") as tar:
            for item in tar:
                if item.type not in (tarfile.REGTYPE, tarfile.DIRTYPE) or item.sparse is not None:
                    raise ValueError("invalid TAR member")
                member(item.name, item.isdir(), item.size, tar.extractfile, item)
    if files:
        raise ValueError(f"missing SDK files: {sorted(files)}")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inspect(root, platform, commit, downloaded):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("expected full source revision")
    target, suffix = PLATFORMS[platform]
    name = f"open-libiec61850-{commit[:12]}-{suffix}"
    archive = root / ("1-" + name)
    expected = {archive.name, "comparison.json", "audit/inventory.json",
                "audit/sdk.cdx.json", "audit/rust-attributions.txt"}
    paths = list(root.rglob("*")) if downloaded else [
        *root.glob("1-*"), root / "comparison.json", root / "audit", *(root / "audit").rglob("*")]
    if ({p.relative_to(root).as_posix() for p in paths} != expected | {"audit"}
            or any(p.is_symlink() for p in paths)
            or any(not (root / n).is_file() or not (root / n).stat().st_size for n in expected)):
        raise ValueError("missing, empty or unexpected SDK artifact member")
    hashes = {n: digest(root / n) for n in expected}
    sha = hashes[archive.name]
    report = json.loads((root / "comparison.json").read_bytes())
    inventory = json.loads((root / "audit/inventory.json").read_bytes())
    component = json.loads((root / "audit/sdk.cdx.json").read_bytes())["metadata"]["component"]
    if (any(d["commit"] != commit or d["target"] != target for d in (report, inventory))
            or report["archive_sha256"] != [sha, sha]
            or component["name"] != name
            or component["hashes"] != [{"alg": "SHA-256", "content": sha}]):
        raise ValueError("SDK, reproduction report, inventory and SBOM disagree")
    check_contents(archive, name.removesuffix(".tar.gz").removesuffix(".zip"), report.get("files"))
    manifest = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
    return archive, sha, hashlib.sha256(manifest).hexdigest()


def accept(root, platform, commit):
    before = inspect(root, platform, commit, False)
    archive, sha, fingerprint = before
    with tempfile.TemporaryDirectory() as tmp:
        private = Path(tmp) / archive.name
        shutil.copyfile(archive, private)
        if digest(private) != sha:
            raise ValueError("archive changed during staging")
        subprocess.run([sys.executable, PEERS, "--upstream-archive", private,
                        "--inventory", root / "audit/inventory.json"], check=True)
    if before != inspect(root, platform, commit, False):
        raise ValueError("artifact changed during acceptance")
    return fingerprint


def source_contract(commit, repository):
    def blob(path):
        return subprocess.check_output(["git", "cat-file", "blob", f"{commit}:{path}"])

    def sha(data):
        return hashlib.sha256(data).hexdigest()

    docs = runpy.run_path(str(Path(__file__).with_name("prepare-release-docs.py")))
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        docs["prepare_docs"](commit, repository, dest, None, "")
        portable = {name: digest(dest / name) for name in docs["SDK_DOCUMENTS"]}
    sources = {"include/openiec61850.h": "crates/openiec61850-ffi/include/openiec61850.h",
               "include/openiec61850_driver.h": "drivers/include/openiec61850_driver.h"}
    for license in ("LICENSE-MIT", "LICENSE-APACHE"):
        sources["share/licenses/openiec61850/" + license] = license
    portable.update({name: sha(blob(path)) for name, path in sources.items()})
    review = {p: sha(blob(p)) for p in ("README.md", "README.ru.md", "docs/USER_GUIDE.md",
              "docs/ru/book.json", "docs/ru/reviewed.json", "docs/STANDARDS_AND_VERIFICATION.md",
              "tests/abi/hosted-gnu-x64.txt", "Cargo.lock")}
    return portable, review


def verify(root, commit, fingerprints, repository=None):
    if {p.name for p in root.iterdir()} != {"sdk-" + p for p in PLATFORMS}:
        raise ValueError("expected both platform artifacts")
    portable, review = source_contract(commit, repository) if repository else ({}, {})
    platforms = {}
    for platform in PLATFORMS:
        folder = root / ("sdk-" + platform)
        archive, sha, actual = inspect(folder, platform, commit, True)
        if actual != fingerprints[platform]:
            raise ValueError(f"{platform} download differs from tested artifact")
        installed = json.loads((folder / "comparison.json").read_bytes())["files"][0]
        for name, expected in portable.items():
            if installed.get(name) != expected:
                raise ValueError(f"{platform} SDK differs from source revision: {name}")
        platforms[platform] = dict(target=PLATFORMS[platform][0], archive=archive.name,
                                   sha256=sha, fingerprint=actual,
                                   audit={p.name: digest(p) for p in (folder / "audit").iterdir()})
        print(platform, commit, actual)
    if repository:
        return dict(schema=1, status="unsigned-candidate", repository=repository, commit=commit,
                    packaged_source_files=portable, review_sources=review, platforms=platforms)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("accept", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--review", type=Path, help="write a new unsigned cross-platform review record")
    args = parser.parse_args()
    if args.review and args.mode != "verify":
        parser.error("--review requires verify mode")
    if args.mode == "accept":
        value = accept(args.directory, os.environ["RUNNER_OS"], os.environ["SOURCE"])
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("fingerprint=" + value, file=out)
    else:
        record = verify(args.directory, os.environ["SOURCE"],
                        {p: os.environ[p.upper() + "_DIGEST"] for p in PLATFORMS},
                        os.environ["GITHUB_REPOSITORY"] if args.review else None)
        if args.review:
            with args.review.open("x", encoding="utf-8", newline="\n") as out:
                out.write(json.dumps(record, sort_keys=True, indent=2) + "\n")
