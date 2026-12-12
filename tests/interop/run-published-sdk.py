"""Read-only acceptance of the unsigned sdk.2 CI assets. No SDK rebuild."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REPO = "SergeiLitvinov/openiec61850"
API = "https://api.github.com/repos/" + REPO
TAG = "v0.0.1-sdk.2"
SOURCE = "6cadfd454751aac0f327b79abcbb4943bca3d3e7"
WORKFLOW = "2e5cad369d62bf06d2c3719a517e17bdfdb95800"
RUN = 47636893447
RELEASE = 470986761
MANIFEST = "102296bf691cec3134bc0f09d73550ea741bbd4c9ab1beb995579530cd145963"
LINUX = "ci-open-libiec61850-6cadfd454751-linux-gnu.tar.gz"
WINDOWS = "ci-open-libiec61850-6cadfd454751-windows-gnu.zip"
SUMS = "CI-SHA256SUMS"
FILES = {
    LINUX: (840439614, "b1d01d15e3ba79fab6dcc6a0866648959e4da0905c19029a2462502f9c0d500e"),
    WINDOWS: (840439618, "e6653280f92d8ade6596d9c45ce7bc45928e80320ee817e7e32ea53a6699e608"),
    SUMS: (840439615, "2cedf0a2bd522db8d49e0c94eb5aff41028b6caacdc77e1134f83781a90f10ae"),
}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def fetch(url, path, headers=""):
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                    "--retry", "3", "--connect-timeout", "30", "--max-time", "600",
                    "--speed-limit", "1024", "--speed-time", "60", "--max-filesize", "134217728",
                    "-H", "@-", "-o", str(path), url], input=headers.encode(), check=True)
    return path


def check_file(path, digest):
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, path.name)


def check_publication(work):
    def api(path):
        return json.loads(fetch(API + path, work / "response").read_bytes())

    ref = api("/git/ref/tags/" + TAG)["object"]
    require(ref["type"] == "commit" and ref["sha"] == SOURCE, "source tag changed")
    run = api(f"/actions/runs/{RUN}/attempts/1")
    require(run["head_sha"] == WORKFLOW and run["conclusion"] == "success"
            and run["path"] == ".github/workflows/sdk.yml", "unexpected CI run")
    release = api("/releases/tags/" + TAG)
    require(release["id"] == RELEASE and not release["draft"], "release changed")
    for name, (asset_id, digest) in FILES.items():
        asset, = [a for a in release["assets"] if a["name"] == name]
        require(asset["id"] == asset_id and asset["digest"] == "sha256:" + digest, name)
        require(asset["state"] == "uploaded", name)


def download(work, recover=False):
    check_publication(work)
    if not recover:
        for name, (_, digest) in FILES.items():
            path = fetch(f"https://github.com/{REPO}/releases/download/{TAG}/{name}", work / name)
            check_file(path, digest)

    image = REPO.lower() + "-sdk"
    url = "https://ghcr.io/v2/" + image
    token_url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{image}:pull"
    token = json.loads(fetch(token_url, work / "response").read_bytes())["token"]
    headers = f"Authorization: Bearer {token}\nAccept: application/vnd.docker.distribution.manifest.v2+json\n"
    path = fetch(f"{url}/manifests/6cadfd4-{RUN}-1", work / "manifest", headers)
    check_file(path, MANIFEST)
    manifest = json.loads(path.read_bytes())

    def blob(descriptor):
        digest = descriptor["digest"]
        require(re.fullmatch("sha256:[0-9a-f]{64}", digest), "invalid descriptor")
        path = fetch(url + "/blobs/" + digest, work / "blob", headers)
        check_file(path, digest[7:])
        require(path.stat().st_size == descriptor["size"], "blob size")
        return path

    labels = json.loads(blob(manifest["config"]).read_bytes())["config"]["Labels"]
    require(labels["org.opencontainers.image.revision"] == SOURCE
            and labels["org.opencontainers.image.source"] == "https://github.com/" + REPO,
            "registry source")
    layer, = manifest["layers"]
    pending = {"sdk/" + name: digest for name, (_, digest) in FILES.items()}
    with tarfile.open(blob(layer), "r|*") as archive:
        for entry in archive:
            if entry.isdir() and entry.name == "sdk":
                continue
            require(entry.isfile() and entry.name in pending, entry.name)
            with archive.extractfile(entry) as stream:
                expected = pending.pop(entry.name)
                if recover:
                    path = work / entry.name.removeprefix("sdk/")
                    with path.open("xb") as out:
                        shutil.copyfileobj(stream, out)
                    check_file(path, expected)
                else:
                    h = hashlib.sha256()
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        h.update(block)
                    require(h.hexdigest() == expected, entry.name)
    require(not pending, "missing registry assets")
    require((work / SUMS).read_text().splitlines() ==
            [f"{FILES[n][1]}  {n}" for n in (LINUX, WINDOWS)], "checksum list")
    check_publication(work)
    print("Verified registry recovery" if recover else "Public Releases and GHCR bytes match",
          SOURCE, flush=True)


def save(destination, recover):
    require(not os.path.lexists(destination), "destination already exists")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        work = Path(tmp)
        download(work, recover)
        ready = work / "ready"
        ready.mkdir()
        for name in FILES:
            (work / name).rename(ready / name)
        require(not os.path.lexists(destination), "destination already exists")
        ready.rename(destination)


def consume(work, directory):
    name = WINDOWS if os.name == "nt" else LINUX
    archive = work / name
    if directory != work:
        shutil.copyfile(directory / name, archive)
    check_file(archive, FILES[name][1])
    shutil.unpack_archive(archive, work / "unpacked")
    sdk, = (work / "unpacked").iterdir()
    for script in ("tools/check-installed-sdk-clients.py", "tests/interop/run-installed-ied.py"):
        subprocess.run([sys.executable, script, sdk], cwd=ROOT, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--download", type=Path, help="verify both channels and save to a new directory")
    mode.add_argument("--recover", type=Path, help="restore from GHCR while Releases metadata is live")
    mode.add_argument("--consume", type=Path, help="verify pinned local bytes and run consumers only")
    args = parser.parse_args()
    if args.download or args.recover:
        save(args.download or args.recover, bool(args.recover))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            if not args.consume:
                download(work)
            consume(work, args.consume or work)
