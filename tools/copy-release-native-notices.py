"""Copy original notices from the locked Cargo archives of native dependencies."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile
import tomllib


NOTICES = {
    "ring": (
        "LICENSE",
        "LICENSE-BoringSSL",
        "LICENSE-other-bits",
        "src/polyfill/once_cell/LICENSE-APACHE",
        "src/polyfill/once_cell/LICENSE-MIT",
        "third_party/fiat/LICENSE",
    ),
    "libsqlite3-sys": ("LICENSE",),
}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def archive_notices(archive, checksum, package_dir, notices):
    required = {f"{package_dir}/{notice}": notice for notice in notices}
    contents = {}
    with archive.open("rb") as raw:
        if hashlib.file_digest(raw, "sha256").hexdigest() != checksum:
            raise ValueError(f"Registry archive differs from Cargo.lock: {package_dir}")
        raw.seek(0)
        with tarfile.open(fileobj=raw, mode="r:gz") as bundle:
            for member in bundle:
                notice = required.get(member.name)
                if notice is None:
                    continue
                if (
                    notice in contents
                    or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or member.sparse is not None
                ):
                    raise ValueError(f"Invalid notice entry: {member.name}")
                with bundle.extractfile(member) as original:
                    contents[notice] = original.read()
                if not contents[notice]:
                    raise ValueError(f"Empty notice entry: {member.name}")
    missing = set(notices) - contents.keys()
    if missing:
        raise ValueError(f"Missing original notices in {package_dir}: {sorted(missing)}")
    return contents


def copy_notices(metadata, lockfile, destination):
    packages = json.loads(metadata.read_text(encoding="utf-8"))["packages"]
    with lockfile.open("rb") as source:
        locked = tomllib.load(source)["package"]
    verified = {}
    for name, notices in NOTICES.items():
        matches = [package for package in packages if package["name"] == name]
        if len(matches) != 1 or matches[0]["source"] != CRATES_IO:
            raise ValueError(f"Expected exactly one crates.io package for {name}")
        package = matches[0]
        version = package["version"]
        if not re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", version):
            raise ValueError(f"Invalid package version for {name}")
        rows = [
            row for row in locked
            if row["name"] == name and row["version"] == version and row.get("source") == CRATES_IO
        ]
        if len(rows) != 1 or not re.fullmatch(r"[0-9a-f]{64}", rows[0].get("checksum", "")):
            raise ValueError(f"Missing exact registry package checksum in Cargo.lock: {name} {version}")

        package_dir = f"{name}-{version}"
        source = Path(package["manifest_path"]).parent
        if source.name != package_dir or source.parent.parent.name != "src":
            raise ValueError(f"Expected a Cargo registry source directory for {package_dir}")
        registry = source.parent.parent.parent
        archive = registry / "cache" / source.parent.name / f"{package_dir}.crate"
        verified[package_dir] = archive_notices(archive, rows[0]["checksum"], package_dir, notices)

    for package_dir, notices in verified.items():
        for notice, contents in notices.items():
            output = destination / package_dir / notice
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(contents)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("lockfile", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        copy_notices(args.metadata, args.lockfile, args.destination)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"Native notice collection failed: {error}\n")
