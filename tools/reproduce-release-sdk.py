"""Build two clean, commit-pinned native SDKs and verify their files and archive bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def run_dlltool(args):
    # GNU dlltool includes its -l argument in COFF symbol names. Keep the
    # output basename stable while preserving rustc's isolated temp directory.
    idx = args.index("-l") + 1
    output = Path(args[idx]).resolve()
    args[idx] = output.name
    idx = args.index("-d") + 1
    args[idx] = str(Path(args[idx]).resolve())
    return subprocess.call(["dlltool", "--deterministic-libraries", *args], cwd=output.parent)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pack_windows_sdk(install, archive, epoch):
    for name in ("libopeniec61850_driver.a", "libopeniec61850_ffi.dll.a"):
        subprocess.run(["ranlib", "-D", install / "lib" / name], check=True)
    manifest = installed_manifest(install)
    zip_sdk(install, archive, epoch)
    check_windows_sdk(archive, install.name, manifest)
    return manifest


def installed_manifest(install):
    return {p.relative_to(install).as_posix(): digest(p) for p in install.rglob("*") if p.is_file()}


def zip_sdk(installation, archive, epoch):
    stamp = time.gmtime(max(315532800, epoch))[:6]
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as output:
        for path in sorted(installation.rglob("*")):
            if path.is_file():
                name = path.relative_to(installation.parent).as_posix()
                entry = zipfile.ZipInfo(name, stamp)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                with path.open("rb") as src, output.open(entry, "w") as dst:
                    shutil.copyfileobj(src, dst)


def check_windows_sdk(archive, bundle, manifest):
    common = runpy.run_path(str(ROOT / "tools/check-release-sdk.py"))["LINUX_RELEASE_FILES"]
    required = (common - {"lib/libopeniec61850_ffi.so"}) | {
        "bin/openiec61850_ffi.dll", "lib/libopeniec61850_ffi.dll.a",
    }
    if missing := required - manifest.keys():
        raise ValueError(f"Missing Windows SDK files: {sorted(missing)}")
    with zipfile.ZipFile(archive) as zipped:
        found = {}
        for entry in zipped.infolist():
            if entry.filename in found:
                raise ValueError(f"Duplicate ZIP entry: {entry.filename}")
            with zipped.open(entry) as stream:
                found[entry.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    if found != {f"{bundle}/{name}": value for name, value in manifest.items()}:
        raise ValueError("ZIP contents differ from installed Windows SDK")


def reproduce(commit, output, repository, offline, check_consumers=False):
    win = os.name == "nt"
    platform = "windows-gnu" if win else "linux-gnu"
    triple = "x86_64-pc-windows-gnu" if win else "x86_64-unknown-linux-gnu"
    revision = subprocess.check_output(["git", "rev-parse", "--verify", commit + "^{commit}"],
                                       cwd=ROOT, text=True).strip()
    epoch = int(subprocess.check_output(["git", "show", "-s", "--format=%ct", revision], cwd=ROOT))
    bundle = f"open-libiec61850-{revision[:12]}-{platform}"
    output.mkdir(parents=True, exist_ok=False)
    manifests = []
    archives = []
    with tempfile.TemporaryDirectory(prefix="sdk-repro-") as tmp:
        roots = [Path(tmp) / label for label in ("first", "second")]
        flags = [f"--remap-path-prefix={root}=/source/open-libiec61850" for root in roots]
        if win:
            dlltool = Path(tmp) / "sdk-dlltool.cmd"
            dlltool.write_text(f'@"{sys.executable}" "{Path(__file__).resolve()}" --dlltool %*\n')
            flags.append(f"-Cdlltool={dlltool}")
            flags.append("-Clink-arg=-Wl,--no-insert-timestamp")
        for number, source in enumerate(roots, 1):
            subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout", str(ROOT), source], check=True)
            env = dict(os.environ, CARGO_TARGET_DIR=str(source / "target"), CARGO_INCREMENTAL="0",
                       SOURCE_DATE_EPOCH=str(epoch), CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
                       CFLAGS=" ".join(f"-ffile-prefix-map={r}=/source/open-libiec61850" for r in roots))
            if offline:
                env["CARGO_NET_OFFLINE"] = "true"

            def run(*args, **kwargs):
                return subprocess.run(args, cwd=source, env=env, check=True, **kwargs)

            run("git", "-c", "core.autocrlf=false", "checkout", "--quiet", "--detach", revision)
            run("cargo", "build", "--lib", "--release", "--workspace", "--all-features", "--locked", "--target", triple)
            build = source / "target/install"
            install = source / "staging" / bundle
            run("cmake", "-S", ".", "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                "-DCMAKE_C_COMPILER=gcc", "-DCMAKE_INSTALL_LIBDIR=lib",
                "-DOPENIEC61850_PREBUILT_PCAP=ON", "-DOPENIEC61850_PREBUILT_DIR=" + str(source / "target" / triple / "release"))
            run("cmake", "--build", build)
            run("cmake", "--install", build, "--prefix", install)
            metadata = source / "target/metadata.json"
            with metadata.open("wb") as stream:
                run("cargo", "metadata", "--locked", "--all-features", "--filter-platform", triple,
                    "--format-version", "1", stdout=stream)
            run(sys.executable, "tools/copy-release-native-notices.py", metadata, "Cargo.lock",
                install / "share/licenses/openiec61850/third-party")
            run(sys.executable, "tools/prepare-release-docs.py", revision, repository, install, source / "notes.md")
            suffix = ".zip" if win else ".tar.gz"
            archive = output / f"{number}-{bundle}{suffix}"
            if win:
                manifest = pack_windows_sdk(install, archive, epoch)
            else:
                manifest = installed_manifest(install)
                with archive.open("xb") as stream:
                    run("bash", "tools/pack-release-sdk.sh", install.parent, bundle, str(epoch), stdout=stream)
                run(sys.executable, "tools/check-release-sdk.py", archive, bundle, install,
                    "--linux-release", "--epoch", str(epoch))
            manifests.append(manifest)
            archives.append(digest(archive))
            print(f"Build {number}: {len(manifest)} files, SHA-256 {archives[-1]}", flush=True)
        compare_builds(output, revision, triple, archives, manifests)
        audit_sdk = runpy.run_path(str(ROOT / "tools/audit-native-sdk.py"))["audit"]
        audit_sdk(install, metadata, source, archive, output / "comparison.json", output / "audit",
                  strict_linkage=check_consumers)
        if check_consumers:
            run(sys.executable, ROOT / "tools/check-installed-sdk-clients.py", install)


def compare_builds(output, revision, triple, archives, manifests):
    report = dict(commit=revision, target=triple, archive_sha256=archives, files=manifests)
    (output / "comparison.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    changed = sorted(k for k in manifests[0].keys() | manifests[1].keys()
                     if manifests[0].get(k) != manifests[1].get(k))
    if changed or archives[0] != archives[1]:
        raise ValueError(f"SDK archives differ; changed files: {changed}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--dlltool"]:
        sys.exit(run_dlltool(sys.argv[2:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit")
    parser.add_argument("output", type=Path)
    parser.add_argument("--repository", default="SergeiLitvinov/openiec61850")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--check-consumers", action="store_true")
    args = parser.parse_args()
    reproduce(args.commit, args.output.resolve(), args.repository, args.offline, args.check_consumers)
