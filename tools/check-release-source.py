"""Validate the file layout of a source release before extracting it."""

import argparse
import re
import tarfile
import tomllib
import unicodedata


REQUIRED = {
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "CMakeLists.txt",
    "bindings/python/openiec61850.py",
    "bindings/python/openiec61850_sntp.py",
    "bindings/python/tests/test_native.py",
    "bindings/python/tests/test_sntp.py",
    "cmake/check-installed-consumers.cmake",
    "drivers/include/openiec61850_driver.h",
    "drivers/tests/driver_test.c",
    "crates/openiec61850-ffi/cbindgen.toml",
    "crates/openiec61850-ffi/include/openiec61850.h",
    "crates/openiec61850-ffi/tests/sntp_driver.c",
    "crates/openiec61850-scl/tests/fixtures/v1/ed2_2.cid",
    "crates/openiec61850-scl/tests/fixtures/v1/ed2_1.cid",
    "crates/openiec61850-server/examples/fixtures/demo.icd",
    "examples/c-consumer/CMakeLists.txt",
    "examples/c-consumer/client.c",
    "examples/c-consumer/common.h",
    "examples/rust-consumer/Cargo.toml",
    "examples/rust-consumer/src/main.rs",
}
LOCAL_ROOTS = {"dist", "lib", "target", "toolchains"}
LOCAL_COMPONENTS = {".git", ".standards", ".idea", ".vscode", "__pycache__", ".ds_store", "thumbs.db"}
LOCAL_SUFFIXES = (".pdb", ".profraw", ".profdata")
DEVICE_NAMES = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {
    f"{family}{number}" for family in ("com", "lpt") for number in "123456789¹²³"
}
INVALID_PATH_CHARACTERS = frozenset('<>:"\\|?*')


def portable_component(component):
    return (
        bool(component)
        and not component.endswith((" ", "."))
        and component.partition(".")[0].rstrip(" ").casefold() not in DEVICE_NAMES
        and all(ord(char) >= 32 and char not in INVALID_PATH_CHARACTERS for char in component)
    )


def local_material(parts):
    return bool(parts) and (
        parts[0] in LOCAL_ROOTS
        or any(part in LOCAL_COMPONENTS or part.startswith("iec61850_developer_pack") for part in parts)
        or parts[-1].endswith(LOCAL_SUFFIXES)
        or (parts[0] == "fuzz" and len(parts) > 1 and parts[1] in {"artifacts", "corpus", "target"})
        or (parts[:2] == ["bindings", "dotnet"] and any(part in {"bin", "obj"} for part in parts[2:]))
        or (parts[:2] == ["bindings", "python"] and len(parts) > 2
            and (parts[2] == "build" or parts[2].endswith(".egg-info")))
    )


def check_archive(path, prefix, *, commit=None):
    seen = set()
    files = set()
    layout = {}
    required = set(REQUIRED)
    with tarfile.open(path, "r:gz") as archive:
        if commit is not None and (
            not re.fullmatch(r"[0-9a-f]{40}", commit) or archive.pax_headers.get("comment") != commit
        ):
            raise ValueError("Source archive Git commit marker differs from the candidate")
        for member in archive:
            parts = member.name.split("/")
            if parts[0] != prefix or not all(map(portable_component, parts)):
                raise ValueError(f"Unexpected archive path: {member.name!r}")
            regular_file = (
                member.type in {tarfile.REGTYPE, tarfile.AREGTYPE} and member.sparse is None
            )
            if not (member.isdir() or (regular_file and len(parts) > 1)):
                raise ValueError(f"Unexpected archive entry type: {member.name!r}")
            if member.mode & 0o7000:
                raise ValueError(f"Unexpected archive entry mode: {member.name!r}")
            relative = parts[1:]
            folded_parts = [unicodedata.normalize("NFC", part.casefold()) for part in relative]
            if local_material(folded_parts):
                raise ValueError(f"Local or external material in source archive: {member.name!r}")
            folded = "/".join(folded_parts)
            if folded in seen:
                raise ValueError(f"Duplicate archive path: {member.name!r}")
            seen.add(folded)

            for depth in range(1, len(relative) + 1):
                spelling = "/".join(relative[:depth])
                key = "/".join(folded_parts[:depth])
                is_file = depth == len(relative) and regular_file
                if layout.setdefault(key, (spelling, is_file)) != (spelling, is_file):
                    raise ValueError(f"Conflicting archive path: {member.name!r}")
            if regular_file:
                filename = "/".join(relative)
                files.add(filename)
                if filename == "Cargo.toml":
                    with archive.extractfile(member) as source:
                        workspace = tomllib.load(source).get("workspace", {})
                    members = workspace.get("members") if isinstance(workspace, dict) else None
                    if not isinstance(members, list) or not members or any(
                        not isinstance(name, str) or not all(map(portable_component, name.split("/")))
                        or not name.startswith("crates/") or "[" in name or "]" in name
                        for name in members
                    ):
                        raise ValueError("Expected explicit crate paths in Cargo workspace members")
                    required.update(f"{name}/Cargo.toml" for name in members)
    missing = required - files
    if missing:
        raise ValueError(f"Required source files missing: {', '.join(sorted(missing))}")
    return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("prefix", help="Expected single top-level directory")
    parser.add_argument("--commit", help="Expected Git archive commit marker")
    args = parser.parse_args()
    try:
        count = check_archive(args.archive, args.prefix, commit=args.commit)
    except (OSError, tarfile.TarError, ValueError) as error:
        parser.exit(1, f"Source archive check failed: {error}\n")
    print(f"Source archive checked: {count} files")


if __name__ == "__main__":
    main()
