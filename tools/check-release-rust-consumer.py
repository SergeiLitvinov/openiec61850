"""Verify the resolved Rust consumer uses the extracted workspace and release lock."""

import argparse
import json
from pathlib import Path
import tomllib

DIRECT_CRATES = {
    "openiec61850-mms",
    "openiec61850-platform",
    "openiec61850-scl",
    "openiec61850-server",
}


def external_packages(lock):
    with lock.open("rb") as stream:
        packages = tomllib.load(stream)["package"]
    external = {}
    for package in packages:
        if "source" not in package:
            continue
        identity = (package["name"], package["version"], package["source"])
        if identity in external:
            raise ValueError(f"Duplicate external package in {lock.name}: {identity!r}")
        external[identity] = package.get("checksum")
    return external


def verify(source, metadata_path):
    source = source.resolve(strict=True)
    consumer = source / "examples" / "rust-consumer"
    with (source / "Cargo.toml").open("rb") as stream:
        workspace = tomllib.load(stream)["workspace"]
    # The release workspace lists its crate directories explicitly.
    manifests = {source / member / "Cargo.toml" for member in workspace["members"]}
    consumer_manifest = consumer / "Cargo.toml"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if Path(metadata["workspace_root"]).resolve(strict=True) != consumer:
        raise ValueError("Rust consumer resolved outside its independent workspace")

    packages = metadata["packages"]
    package_ids = {package["id"] for package in packages}
    if len(package_ids) != len(packages):
        raise ValueError("Cargo metadata contains duplicate package IDs")
    local_packages = {
        package["id"]: Path(package["manifest_path"]).resolve(strict=True)
        for package in packages
        if package["source"] is None
    }
    resolve = metadata["resolve"]
    root = resolve["root"]
    if local_packages.get(root) != consumer_manifest or metadata["workspace_members"] != [root]:
        raise ValueError("Rust consumer is not the root package")
    unexpected = set(local_packages.values()) - manifests - {consumer_manifest}
    if unexpected:
        raise ValueError(f"Local dependencies outside the extracted workspace: {sorted(unexpected)}")

    nodes = {node["id"]: node for node in resolve["nodes"]}
    if (len(nodes) != len(resolve["nodes"]) or nodes.keys() != package_ids
            or any(not set(node["dependencies"]) <= package_ids for node in nodes.values())):
        raise ValueError("Cargo metadata package inventory and dependency graph disagree")
    for node in nodes.values():
        if {dependency["pkg"] for dependency in node["deps"]} != set(node["dependencies"]):
            raise ValueError("Cargo metadata dependency edges disagree")
    root_node = nodes[root]
    direct_manifests = {local_packages.get(package_id) for package_id in root_node["dependencies"]}
    required_manifests = {source / "crates" / name / "Cargo.toml" for name in DIRECT_CRATES}
    if not required_manifests <= direct_manifests:
        raise ValueError("Rust consumer did not resolve its required direct crates from the archive")

    consumer_lock = external_packages(consumer / "Cargo.lock")
    release_lock = external_packages(source / "Cargo.lock")
    changed = consumer_lock.items() - release_lock.items()
    if changed:
        raise ValueError(f"Consumer resolved dependencies outside the release lock: {sorted(changed, key=repr)}")
    resolved_external = {
        (package["name"], package["version"], package["source"])
        for package in packages
        if package["source"] is not None
    }
    if not resolved_external <= consumer_lock.keys():
        raise ValueError("Cargo metadata contains dependencies outside the verified consumer lock")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("metadata", type=Path)
    args = parser.parse_args()
    try:
        verify(args.source, args.metadata)
    except (OSError, ValueError, KeyError, TypeError, StopIteration) as error:
        parser.exit(1, f"Rust consumer check failed: {error}\n")


if __name__ == "__main__":
    main()
