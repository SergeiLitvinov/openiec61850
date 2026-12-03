"""Check that a Rust SBOM archive describes every Cargo workspace crate."""

import argparse
import json
from pathlib import Path, PurePosixPath
import tarfile


def verify_references(document):
    pending = [document["metadata"]["component"], *document.get("components", [])]
    references = set()
    while pending:
        component = pending.pop()
        if "bom-ref" in component:
            ref = component["bom-ref"]
            if not isinstance(ref, str) or not ref or ref in references:
                raise ValueError("Empty or duplicate Rust SBOM component reference")
            references.add(ref)
        pending.extend(component.get("components", []))
    for edge in document.get("dependencies", []):
        for ref in [edge["ref"], *edge.get("dependsOn", []), *edge.get("provides", [])]:
            if ref not in references:
                raise ValueError(f"Unknown Rust SBOM dependency reference: {ref}")


def verify(archive, metadata_path, target):
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    root = Path(metadata["workspace_root"])
    members = set(metadata["workspace_members"])
    packages = {
        Path(package["manifest_path"]).parent.relative_to(root).as_posix(): package
        for package in metadata["packages"]
        if package["id"] in members
    }
    if not members or len(packages) != len(members):
        raise ValueError("Incomplete Cargo workspace metadata")

    with tarfile.open(archive, "r:gz") as bundle:
        for entry in bundle:
            path = PurePosixPath(entry.name)
            directory = path.parent.as_posix()
            if (
                not entry.isfile()
                or entry.issparse()
                or entry.name != path.as_posix()
                or not path.name.endswith(f"{target}.cdx.json")
                or directory not in packages
            ):
                raise ValueError(f"Unexpected or duplicate SBOM entry: {entry.name}")
            package = packages.pop(directory)
            with bundle.extractfile(entry) as source:
                document = json.load(source)
            component = document.get("metadata", {}).get("component", {})
            if (
                document.get("bomFormat") != "CycloneDX"
                or document.get("specVersion") != "1.5"
                or component.get("name") != package["name"]
                or component.get("version") != package["version"]
            ):
                raise ValueError(f"SBOM format or crate identity mismatch: {entry.name}")
            verify_references(document)

    if packages:
        raise ValueError(f"Missing workspace SBOMs: {', '.join(sorted(packages))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("cargo_metadata", type=Path)
    parser.add_argument("target")
    args = parser.parse_args()
    try:
        verify(args.archive, args.cargo_metadata, args.target)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError) as error:
        parser.exit(1, f"Rust SBOM check failed: {error}\n")


if __name__ == "__main__":
    main()
