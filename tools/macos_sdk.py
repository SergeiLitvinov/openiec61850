"""Build an unsigned Apple Silicon candidate for the installed-bindings CI job."""
import argparse
import gzip
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile

from tools.macho_sdk import DEPLOYMENT, DYLIB, dependencies, deployment
from tools.sdk_artifact import check_contents, digest

ROOT = Path(__file__).resolve().parents[1]


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def pack(prefix, archive, bundle):
    manifest = {}
    with archive.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|") as tar:
            for p in sorted(prefix.rglob("*"), key=lambda p: p.relative_to(prefix).as_posix()):
                if p.is_symlink():
                    raise ValueError(p)
                if p.is_dir():
                    continue
                if not p.is_file():
                    raise ValueError(p)
                name = p.relative_to(prefix).as_posix()
                manifest[name] = digest(p)
                entry = tarfile.TarInfo(bundle + "/" + name)
                entry.size = p.stat().st_size
                entry.mode = 0o755 if p.name == DYLIB else 0o644
                with p.open("rb") as stream:
                    tar.addfile(entry, stream)
    return manifest


def compare(first, second, bundle, manifests):
    hashes = [digest(first), digest(second)]
    if hashes[0] != hashes[1]:
        changed = sorted(k for k in manifests[0].keys() | manifests[1].keys()
                         if manifests[0].get(k) != manifests[1].get(k))
        raise ValueError(f"macOS archives differ; changed files: {changed}")
    check_contents(first, bundle, manifests)
    return hashes


def verify_download(original, downloaded, revision):
    """Compare the exact artifact returned by Actions with the tested local kit."""
    bundle = f"open-libiec61850-{revision[:12]}-macos-arm64"
    archive = downloaded / (bundle + ".tar.gz")
    expected = {archive.name, "comparison.json", "audit/inventory.json",
                "audit/sdk.cdx.json", "audit/rust-attributions.txt"}

    def files(root):
        found = {}
        for path in root.rglob("*"):
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError(f"Unexpected file type: {path}")
            if path.is_file():
                found[path.relative_to(root).as_posix()] = digest(path)
        if found.keys() != expected:
            raise ValueError("Unexpected macOS artifact inventory")
        return found

    hashes = files(downloaded)
    if hashes != files(original):
        raise ValueError("Downloaded macOS artifact differs from the tested kit")
    report = json.loads((downloaded / "comparison.json").read_text(encoding="utf-8"))
    if (report["commit"] != revision or report["target"] != "aarch64-apple-darwin"
            or report["deployment_target"] != DEPLOYMENT
            or report["archive_sha256"] != [hashes[archive.name]] * 2):
        raise ValueError("Wrong macOS candidate identity")
    check_contents(archive, bundle, report["files"])
    print(f"Verified macOS ARM64 SDK {revision} SHA-256 {hashes[archive.name]}")


def main():
    if (sys.platform, platform.machine()) != ("darwin", "arm64"):
        raise SystemExit("requires an Apple Silicon runner")
    revision = output("git", "rev-parse", "HEAD")
    if revision != os.environ["GITHUB_SHA"] or output("git", "status", "--porcelain"):
        raise ValueError("expected a clean CI revision")
    env = dict(os.environ, MACOSX_DEPLOYMENT_TARGET=DEPLOYMENT, ZERO_AR_DATE="1", CARGO_INCREMENTAL="0",
               SOURCE_DATE_EPOCH=output("git", "show", "-s", "--format=%ct", revision))

    def run(*args):
        subprocess.run(args, cwd=ROOT, env=env, check=True)

    work = ROOT / "target/installed-consumers"
    work.mkdir(parents=True)
    build = work / "library"
    relocated = work / "relocated prefix"
    bundle = f"open-libiec61850-{revision[:12]}-macos-arm64"
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        stage = Path(tmp)
        metadata = stage / "metadata.json"
        metadata.write_text(output("cargo", "metadata", "--locked", "--format-version", "1",
                                   "--all-features"), encoding="utf-8")
        manifests = []
        first, second = stage / (bundle + ".tar.gz"), stage / "second.tar.gz"
        for archive in (first, second):
            prefix = stage / "install"
            run("cmake", "-S", ROOT, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
                "-DCMAKE_INSTALL_LIBDIR=lib", "-DOPENIEC61850_BUILD_EXAMPLES=ON")
            run("cmake", "--build", build, "--parallel", "4")
            run("ctest", "--test-dir", build, "--output-on-failure")
            run("cmake", "--install", build, "--prefix", prefix)
            run(sys.executable, "tools/copy-release-native-notices.py", metadata, ROOT / "Cargo.lock",
                prefix / "share/licenses/openiec61850/third-party")
            manifests.append(pack(prefix, archive, bundle))
            shutil.rmtree(prefix)
            if archive == first:
                shutil.rmtree(build)
        hashes = compare(first, second, bundle, manifests)
        with tarfile.open(first) as tar:
            tar.extractall(stage, filter="data")
        (stage / bundle).rename(relocated)
        imports = dependencies(relocated / "lib")
        run("cmake", f"-Dinstalled_prefix={relocated}", "-P", "cmake/check-installed-consumers.cmake")
        run(sys.executable, "tools/check-installed-sdk-clients.py", relocated)
        for binary in (relocated / "lib" / DYLIB, work / "static/consumer", work / "shared/consumer"):
            deployment(binary)
        report = dict(deployment_target=DEPLOYMENT, commit=revision, target="aarch64-apple-darwin", archive_sha256=hashes,
                      files=manifests, dependencies=imports, rustc=output("rustc", "-Vv"))
        result = work / "candidate"
        result.mkdir()
        first.rename(result / first.name)
        (result / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        audit = runpy.run_path(str(ROOT / "tools/audit-native-sdk.py"))["audit"]
        audit(relocated, metadata, ROOT, result / first.name, result / "comparison.json",
              result / "audit", strict_linkage=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-download", type=Path)
    args = parser.parse_args()
    if args.verify_download is None:
        main()
    else:
        verify_download(ROOT / "target/installed-consumers/candidate",
                        args.verify_download, os.environ["GITHUB_SHA"])
