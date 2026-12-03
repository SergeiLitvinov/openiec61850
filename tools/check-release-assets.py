"""Verify the exact release asset inventory and its SHA-256 manifest."""

import argparse
import hashlib
import json
from pathlib import Path
import posixpath
import re
import stat
import tarfile


SUFFIXES = (
    "-build-environment.txt",
    "-build-metadata.json",
    "-linux-gnu.cdx.json",
    "-linux-gnu.tar.gz",
    "-native-linkage.txt",
    "-rust-licenses.json",
    "-rust-sboms.tar.gz",
    "-source.tar.gz",
)
MANIFEST = "SHA256SUMS"
MANIFEST_ROW = re.compile(rb"([0-9a-f]{64})  ([A-Za-z0-9.+_-]+)")


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key!r}")
        result[key] = value
    return result


def verify_sbom_binary(path, library, digest):
    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_json_object)
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX binary SBOM")
    metadata = document.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("Invalid binary SBOM metadata")
    if "component" not in metadata:
        return
    root = metadata["component"]
    if not isinstance(root, dict):
        raise ValueError("Invalid binary SBOM root component")
    if root.get("type") != "file":
        return
    name = root.get("name")
    if not isinstance(name, str) or name.replace("\\", "/").rsplit("/", 1)[-1] != library:
        raise ValueError("Binary SBOM root file name differs from the SDK library")
    hashes = root.get("hashes", [])
    if not isinstance(hashes, list) or any(not isinstance(entry, dict) for entry in hashes):
        raise ValueError("Invalid binary SBOM root hashes")
    for entry in hashes:
        if entry.get("alg") == "SHA-256":
            content = entry.get("content")
            if not isinstance(content, str) or content.lower() != digest:
                raise ValueError("Binary SBOM root SHA-256 differs from the SDK library")


def verify_sdk_binary(directory, label):
    stem = f"open-libiec61850-{label}"
    metadata = json.loads(
        (directory / f"{stem}-build-metadata.json").read_text(encoding="utf-8"),
        object_pairs_hook=unique_json_object,
    )
    digest = metadata.get("binary_sha256") if isinstance(metadata, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Missing or invalid SDK library SHA-256 in build metadata")
    bundle = f"{stem}-linux-gnu"
    library = "libopeniec61850_ffi.so"
    library_name = f"{bundle}/lib/{library}"
    found = False
    with tarfile.open(directory / f"{bundle}.tar.gz", "r:gz") as archive:
        for member in archive:
            if posixpath.normpath(member.name) != library_name:
                continue
            if member.name != library_name:
                raise ValueError("Non-canonical SDK library path")
            if found or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None:
                raise ValueError("Duplicate or non-regular SDK library")
            with archive.extractfile(member) as binary:
                if hashlib.file_digest(binary, "sha256").hexdigest() != digest:
                    raise ValueError("SDK library SHA-256 differs from build metadata")
            found = True
    if not found:
        raise ValueError("SDK library is missing from the archive")
    verify_sbom_binary(directory / f"{bundle}.cdx.json", library, digest)


def verify_github_release(release, release_id, tag, state, directory, checksums, asset_ids):
    draft = state == "draft"
    prerelease = "-" in tag.split("+", 1)[0]
    if not isinstance(release, dict) or (
        type(release.get("id")) is not int
        or release["id"] != release_id
        or release.get("tag_name") != tag
        or release.get("name") != f"open-libiec61850 {tag}"
        or release.get("draft") is not draft
        or release.get("prerelease") is not prerelease
        or (not draft and release.get("immutable") is not True)
    ):
        raise ValueError(f"Unexpected GitHub {state} release metadata")

    notes = (directory / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    body = release.get("body")
    if not isinstance(body, str) or body.replace("\r\n", "\n").rstrip("\n") != notes.rstrip("\n"):
        raise ValueError("GitHub release body differs from the verified release notes")

    assets = release.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Missing GitHub release asset inventory")
    if (not isinstance(asset_ids, dict) or asset_ids.keys() != checksums.keys()
            or any(type(value) is not int or value <= 0 for value in asset_ids.values())
            or len(set(asset_ids.values())) != len(asset_ids)):
        raise ValueError("Invalid expected GitHub release asset IDs")
    seen = set()
    for asset in assets:
        name = asset.get("name") if isinstance(asset, dict) else None
        if not isinstance(name, str) or name not in checksums or name in seen:
            raise ValueError(f"Unexpected or duplicate GitHub release asset: {name!r}")
        if (
            asset.get("state") != "uploaded"
            or type(asset.get("size")) is not int
            or asset["size"] != (directory / name).stat().st_size
            or asset.get("digest") != f"sha256:{checksums[name]}"
        ):
            raise ValueError(f"GitHub release asset differs from the candidate: {name!r}")
        if type(asset.get("id")) is not int or asset["id"] != asset_ids[name]:
            raise ValueError(f"GitHub release asset ID differs from the upload receipt: {name!r}")
        seen.add(name)
    if seen != checksums.keys():
        raise ValueError("GitHub release asset inventory is incomplete")


def verify_candidate_identity(directory, label, tagged, commit, tag_object):
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("Expected full candidate commit SHA")
    if tagged:
        if not re.fullmatch(r"[0-9a-f]{40}", tag_object or ""):
            raise ValueError("Expected full annotated tag object SHA")
    elif tag_object or not re.fullmatch(r"snapshot-[0-9a-f]{12,40}", label) or not commit.startswith(label[9:]):
        raise ValueError("Snapshot label or tag object differs from candidate")

    stem = f"open-libiec61850-{label}"
    metadata = json.loads((directory / f"{stem}-build-metadata.json").read_bytes(),
                          object_pairs_hook=unique_json_object)
    expected = {"commit": commit, "ref": f"v{label}" if tagged else "snapshot", "tag_object": tag_object or ""}
    if not isinstance(metadata, dict) or any(metadata.get(key) != value for key, value in expected.items()):
        raise ValueError("Build metadata differs from expected candidate identity")
    with tarfile.open(directory / f"{stem}-source.tar.gz", "r:gz") as source:
        if source.pax_headers.get("comment") != commit:
            raise ValueError("Source archive differs from expected candidate commit")


def verify_assets(directory, label, *, tagged=False, attestations=False, expected_digest=None,
                  github_release=None, release_state=None, release_id=None, asset_ids=None,
                  check_sdk_binary=False, expected_commit=None, expected_tag_object=None):
    if not re.fullmatch(r"[A-Za-z0-9.+_-]+", label):
        raise ValueError("Invalid release label")
    payloads = {f"open-libiec61850-{label}{suffix}" for suffix in SUFFIXES}
    if tagged:
        payloads.add("RELEASE_NOTES.md")
    if attestations:
        payloads.update(("provenance.sigstore.json", "sbom.sigstore.json"))

    expected_files = payloads | {MANIFEST}
    actual_files = set()
    for path in directory.iterdir():
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"Non-regular release asset: {path.name!r}")
        actual_files.add(path.name)
    if actual_files != expected_files:
        raise ValueError(
            f"Release inventory mismatch (missing: {sorted(expected_files - actual_files)!r}, "
            f"unexpected: {sorted(actual_files - expected_files)!r})"
        )

    # GNU sha256sum writes 64 hex digits, two spaces, the name and LF per file.
    expected_size = sum(67 + len(name) for name in payloads)
    with (directory / MANIFEST).open("rb") as stream:
        manifest = stream.read(expected_size + 1)
    if len(manifest) != expected_size or not manifest.endswith(b"\n"):
        raise ValueError("Invalid checksum manifest length or line ending")
    manifest_digest = hashlib.sha256(manifest).hexdigest()
    if expected_digest is not None and manifest_digest != expected_digest:
        raise ValueError("Checksum manifest differs from the verified candidate")

    checksums = {}
    for row in manifest.split(b"\n")[:-1]:
        match = MANIFEST_ROW.fullmatch(row)
        if match is None:
            raise ValueError("Invalid checksum manifest entry")
        digest, encoded_name = match.groups()
        name = encoded_name.decode("ascii")
        if name not in payloads or name in checksums:
            raise ValueError(f"Unexpected or duplicate checksum entry: {name!r}")
        checksums[name] = digest.decode("ascii")
    if checksums.keys() != payloads:
        raise ValueError("Checksum manifest does not cover the exact release inventory")

    for name, digest in checksums.items():
        with (directory / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Checksum mismatch: {name!r}")
    if expected_commit is not None or expected_tag_object is not None:
        verify_candidate_identity(directory, label, tagged, expected_commit, expected_tag_object)
    if check_sdk_binary:
        verify_sdk_binary(directory, label)
    if github_release is not None:
        if (not tagged or release_state not in {"draft", "published"} or expected_digest is None
                or type(release_id) is not int or release_id <= 0):
            raise ValueError("GitHub release verification requires a verified tagged candidate")
        verify_github_release(
            json.loads(github_release.read_text(encoding="utf-8"), object_pairs_hook=unique_json_object),
            release_id, f"v{label}", release_state,
            directory, {**checksums, MANIFEST: manifest_digest}, asset_ids,
        )
    elif any(value is not None for value in (release_state, release_id, asset_ids)):
        raise ValueError("GitHub release verification requires the release response")
    return manifest_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("label")
    parser.add_argument("--tagged", choices=("true", "false"), default="false")
    parser.add_argument("--attestations", choices=("true", "false"), default="false")
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument("--expected-commit")
    parser.add_argument("--expected-tag-object")
    parser.add_argument("--check-sdk-binary", action="store_true",
                        help="Compare the archived library with its SHA-256 in build metadata")
    parser.add_argument("--github-release", type=Path)
    parser.add_argument("--release-state", choices=("draft", "published"))
    parser.add_argument("--expected-release-id", type=int)
    parser.add_argument("--expected-asset-ids")
    args = parser.parse_args()
    release_args = (args.github_release, args.release_state, args.expected_release_id, args.expected_asset_ids)
    if any(value is not None for value in release_args) and any(value is None for value in release_args):
        parser.error("GitHub release verification requires the response, state, release ID and asset IDs")
    try:
        digest = verify_assets(
            args.directory, args.label,
            tagged=args.tagged == "true",
            attestations=args.attestations == "true",
            expected_digest=args.expected_manifest_sha256,
            expected_commit=args.expected_commit, expected_tag_object=args.expected_tag_object,
            check_sdk_binary=args.check_sdk_binary,
            github_release=args.github_release, release_state=args.release_state,
            release_id=args.expected_release_id,
            asset_ids=json.loads(args.expected_asset_ids, object_pairs_hook=unique_json_object)
            if args.expected_asset_ids is not None else None,
        )
    except (OSError, ValueError, EOFError, tarfile.TarError) as error:
        parser.exit(1, f"Release asset check failed: {error}\n")
    print(digest)


if __name__ == "__main__":
    main()
