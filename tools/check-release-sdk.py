"""Compare every native SDK archive member with the installed release tree."""

import argparse
import hashlib
from pathlib import Path
import stat
import tarfile


SDK_TREES = ("lib", "include", "share")
LINUX_RELEASE_FILES = {
    "README.md",
    "SECURITY.md",
    "docs/DEVELOPMENT.md",
    "docs/USER_GUIDE.md",
    "include/openiec61850.h",
    "include/openiec61850_driver.h",
    "lib/libopeniec61850_ffi.a",
    "lib/libopeniec61850_ffi.so",
    "lib/libopeniec61850_driver.a",
    "lib/pkgconfig/openiec61850.pc",
    "lib/cmake/OpenIEC61850/OpenIEC61850Config.cmake",
    "lib/cmake/OpenIEC61850/OpenIEC61850ConfigVersion.cmake",
    "lib/cmake/OpenIEC61850Driver/OpenIEC61850DriverConfig.cmake",
    "lib/cmake/OpenIEC61850Driver/OpenIEC61850DriverTargets.cmake",
    "lib/cmake/OpenIEC61850Driver/OpenIEC61850DriverTargets-release.cmake",
    "share/licenses/openiec61850/LICENSE-MIT",
    "share/licenses/openiec61850/LICENSE-APACHE",
}


def installed_entries(root):
    root_mode = root.lstat().st_mode
    if not stat.S_ISDIR(root_mode):
        raise ValueError("Installed SDK root is not a directory")
    for name in SDK_TREES:
        tree = root / name
        if not stat.S_ISDIR(tree.lstat().st_mode):
            raise ValueError(f"Installed SDK tree is not a directory: {name!r}")
    entries = {".": root_mode}
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise ValueError(f"Unexpected installed SDK entry type: {relative!r}")
        entries[relative] = mode
    return entries


def check_sdk(archive_path, prefix, installation, *, epoch=None, linux_release=False):
    expected = installed_entries(installation)
    if linux_release:
        missing = LINUX_RELEASE_FILES - {
            name for name, mode in expected.items() if stat.S_ISREG(mode)
        }
        if missing:
            raise ValueError(f"Required Linux SDK files missing: {sorted(missing)!r}")
    seen = set()
    matched = set()
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if parts[0] != prefix or any(
                part in {"", ".", ".."} or "\\" in part for part in parts
            ):
                raise ValueError(f"Unexpected SDK archive path: {member.name!r}")
            if member.name in seen:
                raise ValueError(f"Duplicate SDK archive path: {member.name!r}")
            seen.add(member.name)
            regular = member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None
            if not (member.isdir() or (regular and len(parts) > 1)) or member.mode & 0o7000:
                raise ValueError(f"Unexpected SDK archive entry type or mode: {member.name!r}")
            relative = "/".join(parts[1:]) or "."
            mode = expected.get(relative)
            if mode is None:
                raise ValueError(f"Unexpected SDK entry: {relative!r}")
            if member.isdir() != stat.S_ISDIR(mode):
                raise ValueError(f"SDK entry type differs: {relative!r}")
            if member.mode != stat.S_IMODE(mode):
                raise ValueError(f"SDK permissions differ: {relative!r}")
            if epoch is not None and (member.uid != 0 or member.gid != 0 or member.mtime != epoch):
                raise ValueError(f"SDK archive ownership or timestamp differs: {relative!r}")
            if regular:
                if member.size != (installation / relative).stat().st_size:
                    raise ValueError(f"SDK file size differs: {relative!r}")
                with (
                    archive.extractfile(member) as archived,
                    (installation / relative).open("rb") as local,
                ):
                    archived_digest = hashlib.file_digest(archived, "sha256").digest()
                    local_digest = hashlib.file_digest(local, "sha256").digest()
                if archived_digest != local_digest:
                    raise ValueError(f"SDK file contents differ: {relative!r}")
            matched.add(relative)

    missing = expected.keys() - matched
    if missing:
        raise ValueError(f"SDK entries missing from archive: {sorted(missing)!r}")
    return len(matched)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("prefix")
    parser.add_argument("installation", type=Path)
    parser.add_argument("--epoch", type=int, help="Require root ownership and this timestamp")
    parser.add_argument("--linux-release", action="store_true",
                        help="Require the published Linux SDK files")
    args = parser.parse_args()
    try:
        count = check_sdk(args.archive, args.prefix, args.installation, epoch=args.epoch,
                          linux_release=args.linux_release)
    except (OSError, tarfile.TarError, ValueError) as error:
        parser.exit(1, f"SDK archive check failed: {error}\n")
    print(f"Verified {count} SDK entries")


if __name__ == "__main__":
    main()
