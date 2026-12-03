"""Pack the managed SDK and build standalone Release consumers from its local feed."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def verify(dotnet, version, native, ied_output):
    projects = Path(__file__).resolve().parents[2] / "bindings/dotnet"
    with tempfile.TemporaryDirectory(prefix="openiec nuget ") as directory:
        work = Path(directory)
        feed = work / "feed"
        cache = work / "cache"
        env = dict(os.environ, NUGET_PACKAGES=str(cache), DOTNET_CLI_HOME=str(work),
                   DOTNET_CLI_TELEMETRY_OPTOUT="1")

        def run(*args):
            subprocess.run([dotnet, *args], cwd=work, env=env, check=True)

        def copy_project(name, parent):
            dest = parent / name
            shutil.copytree(projects / name, dest, ignore=shutil.ignore_patterns("bin", "obj"))
            return dest / (name + ".csproj")

        library = copy_project("OpenIec61850", work / "producer")
        feed.mkdir()
        run("pack", library, "-c", "Release", "-o", feed, "-p:PackageVersion=" + version,
            "-p:RestoreSources=" + str(feed))
        package, = feed.glob("*.nupkg")
        expected = hashlib.sha512(package.read_bytes()).digest()
        reference = "-p:SmokePackageVersion=" + version
        for name in ("Smoke", "SvSampleSmoke", "RSessionSmoke", "SntpSmoke", "RSessionPeer"):
            project = copy_project(name, work / "consumers")
            run("restore", project, "--source", feed, reference)
            assets = json.loads((project.parent / "obj/project.assets.json").read_text("utf-8-sig"))
            entry = assets["libraries"]["OpenIec61850/" + version]
            restored = cache / entry["path"] / package.name.lower()
            if entry["type"] != "package" or hashlib.sha512(restored.read_bytes()).digest() != expected:
                raise RuntimeError(f"{name} did not restore the freshly packed SDK")
            output = ied_output if name == "Smoke" else work / "out" / name
            run("build", project, "-c", "Release", "--no-restore", reference, "-o", output)
            if name in ("SvSampleSmoke", "RSessionSmoke", "SntpSmoke"):
                run(output / (name + ".dll"), native)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--version", required=True)
    parser.add_argument("--ied-output", type=Path, required=True)
    args = parser.parse_args()
    verify(args.dotnet, args.version, Path(os.environ["OPENIEC61850_LIBRARY"]).resolve(strict=True),
           args.ied_output.resolve())
