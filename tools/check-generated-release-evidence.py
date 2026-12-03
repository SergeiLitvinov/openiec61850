"""Repeat native release evidence generation using the two verified SDK archives."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import zipfile

TOOLS = Path(__file__).resolve().parent


def check(sdk, generated):
    record = json.loads((sdk / "comparison.json").read_bytes())
    sums = []
    for i, label in enumerate(("first", "second")):
        dest = generated / label
        models = dest / "scl-model-digests.json"
        with tarfile.open(dest / "source.tar.gz") as source:
            if source.pax_headers.get("comment") != record["commit"]:
                raise ValueError("Generated sources and SDK refer to different commits")
        archive, = sdk.glob(f"{i+1}-*")
        win = os.name == "nt"
        name = "bin/openiec61850_ffi.dll" if win else "lib/libopeniec61850_ffi.so"
        bundle = archive.name.split("-", 1)[1].removesuffix(".zip").removesuffix(".tar.gz")
        if (win and not bundle.endswith("-windows-gnu")) or (not win and not bundle.endswith("-linux-gnu")):
            raise ValueError("Expected a native SDK")
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != record["archive_sha256"][i]:
                raise ValueError("SDK archive differs from reproduction manifest")
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / Path(name).name
            if win:
                with zipfile.ZipFile(archive) as z:
                    binary.write_bytes(z.read(bundle + "/" + name))
            else:
                with tarfile.open(archive) as z:
                    binary.write_bytes(z.extractfile(bundle + "/" + name).read())
            if hashlib.sha256(binary.read_bytes()).hexdigest() != record["files"][i][name]:
                raise ValueError("SDK library digest mismatch")
            epoch = subprocess.check_output(["git", "show", "-s", "--format=%ct", record["commit"]],
                                            cwd=TOOLS.parent, text=True).strip()
            env = dict(os.environ, SOURCE_DATE_EPOCH=epoch, SYFT_CHECK_FOR_APP_UPDATE="false", LC_ALL="C")
            evidence = dest / "native"
            evidence.mkdir(exist_ok=True)
            scan = evidence / "binary.cdx.json"
            subprocess.run(["syft", "scan", "file:" + binary.name, "-o", "cyclonedx-json=" + str(scan)],
                           cwd=tmp, env=env, check=True)
            runpy.run_path(str(TOOLS / "normalize-release-scan.py"))["normalize"](scan, binary)
            doc = runpy.run_path(str(TOOLS / "release-build-metadata.py"))["metadata"](
                binary, models, record["commit"], record["target"], epoch)
            (evidence / "build-metadata.json").write_bytes((json.dumps(doc, indent=2) + "\n").encode())
            if win:
                environment = [subprocess.check_output(cmd, text=True).strip() for cmd in (
                    ["rustc", "-vV"], ["cargo", "-V"], ["gcc", "-dumpfullversion"], ["ld", "-v"])]
                (evidence / "build-environment.txt").write_bytes(("\n".join(environment) + "\n").encode())
                imports = subprocess.check_output(["objdump", "-p", binary], text=True)
                dlls = sorted({line.split("DLL Name:")[1].strip().lower() for line in imports.splitlines()
                               if "DLL Name:" in line})
                if not dlls:
                    raise ValueError("No PE imports in SDK library")
                (evidence / "native-linkage.txt").write_bytes(("\n".join(dlls) + "\n").encode())
            else:
                for script, args, filename in [("release-build-environment.sh", [], "build-environment.txt"),
                                               ("release-native-linkage.sh", [binary], "native-linkage.txt")]:
                    with (evidence / filename).open("wb") as stream:
                        subprocess.run(["bash", TOOLS / script, *args], env=env, stdout=stream, check=True)
        files = [p for p in dest.rglob("*") if p.is_file() and p.name != "SHA256SUMS"]
        lines = []
        for path in sorted(files):
            with path.open("rb") as stream:
                lines.append(hashlib.file_digest(stream, "sha256").hexdigest() + "  " + path.relative_to(dest).as_posix())
        sums.append(lines)
        (evidence / "SHA256SUMS").write_bytes(("\n".join(lines) + "\n").encode())
    if sums[0] != sums[1]:
        raise ValueError("Generated artifacts differ; compare native/SHA256SUMS")
    print("Verified", len(sums[0]), "generated outputs twice for", record["target"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdk", type=Path)
    parser.add_argument("generated", type=Path)
    args = parser.parse_args()
    check(args.sdk.resolve(), args.generated.resolve())
