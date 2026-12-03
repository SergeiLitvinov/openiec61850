"""Compare CycloneDX component identities from the candidate and rebuilt binary."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re


FIELDS = ("type", "group", "name", "version", "purl")
HASH_WIDTHS = {"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def inventory(path, binary_name=None, binary_digest=None):
    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError(f"Expected a CycloneDX document: {path}")
    components = document.get("components", [])
    if not isinstance(components, list):
        raise ValueError(f"Expected a component array: {path}")
    identities = Counter()
    hashes = Counter()
    references = {}
    pending = [(component, ()) for component in components]
    metadata = document.get("metadata", {})
    checked_binary_name = False
    if not isinstance(metadata, dict):
        raise ValueError(f"Expected a metadata object: {path}")
    if "component" in metadata:
        root = metadata["component"]
        if isinstance(root, dict) and root.get("type") == "file" and isinstance(root.get("name"), str):
            # Syft can report the scan path as the root file name.
            root = {**root, "name": root["name"].replace("\\", "/").rsplit("/", 1)[-1]}
            if binary_name is not None:
                if root["name"] != binary_name:
                    raise ValueError(f"Root file name differs from the library: {path}")
                checked_binary_name = True
        pending.append((root, ("metadata.component",)))
    checked_binary_digest = False
    while pending:
        component, parents = pending.pop()
        if not isinstance(component, dict):
            raise ValueError(f"Expected a component object: {path}")
        identity = tuple(component.get(field) for field in FIELDS)
        if (not all(value is None or isinstance(value, str) for value in identity)
                or not identity[0] or not identity[2]):
            raise ValueError(f"Invalid component identity: {path}")
        location = (*parents, identity)
        identities[location] += 1
        component_hashes = component.get("hashes", [])
        if not isinstance(component_hashes, list):
            raise ValueError(f"Expected a component hash array: {path}")
        for entry in component_hashes:
            if (not isinstance(entry, dict)
                    or not isinstance(entry.get("alg"), str) or not entry["alg"]
                    or not isinstance(entry.get("content"), str)
                    or not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", entry["content"])):
                raise ValueError(f"Invalid component hash: {path}")
            expected_width = HASH_WIDTHS.get(entry["alg"])
            if expected_width is not None and len(entry["content"]) != expected_width:
                raise ValueError(f"Invalid {entry['alg']} component hash width: {path}")
            hashes[location, entry["alg"], entry["content"].lower()] += 1
            if (binary_digest is not None and parents == ("metadata.component",)
                    and identity[0] == "file" and entry["alg"] == "SHA-256"):
                if entry["content"].lower() != binary_digest:
                    raise ValueError(f"Root SHA-256 differs from the library: {path}")
                checked_binary_digest = True
        if "bom-ref" in component:
            reference = component["bom-ref"]
            if not isinstance(reference, str) or not reference or reference in references:
                raise ValueError(f"Invalid or duplicate component reference: {path}")
            references[reference] = location
        children = component.get("components", [])
        if not isinstance(children, list):
            raise ValueError(f"Expected a nested component array: {path}")
        pending.extend((child, location) for child in children)
    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise ValueError(f"Expected a dependency array: {path}")
    edges = Counter()
    sources = set()
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise ValueError(f"Expected a dependency object: {path}")
        source = dependency.get("ref")
        if not isinstance(source, str) or source not in references or source in sources:
            raise ValueError(f"Unknown or duplicate dependency source: {path}")
        sources.add(source)
        for relation in ("dependsOn", "provides"):
            targets = dependency.get(relation, [])
            if not isinstance(targets, list):
                raise ValueError(f"Expected an array for {relation}: {path}")
            seen = set()
            for target in targets:
                if not isinstance(target, str) or target not in references or target in seen:
                    raise ValueError(f"Unknown or duplicate dependency target: {path}")
                seen.add(target)
                origin, destination = references[source], references[target]
                if identities[origin] != 1 or identities[destination] != 1:
                    raise ValueError(f"Ambiguous component identity in dependency graph: {path}")
                edges[origin, relation, destination] += 1
    return (identities, hashes, edges), checked_binary_name, checked_binary_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("rebuilt", type=Path)
    parser.add_argument("--binary", type=Path, help="Library to verify against the declared file root")
    args = parser.parse_args()
    try:
        digest = None
        name = None
        if args.binary is not None:
            name = args.binary.name
            with args.binary.open("rb") as binary:
                digest = hashlib.file_digest(binary, "sha256").hexdigest()
        candidate_inventory, candidate_name, candidate_digest = inventory(
            args.candidate, name, digest)
        rebuilt_inventory, rebuilt_name, rebuilt_digest = inventory(
            args.rebuilt, name, digest)
        candidate, candidate_hashes, candidate_edges = candidate_inventory
        rebuilt, rebuilt_hashes, rebuilt_edges = rebuilt_inventory
        if candidate != rebuilt:
            raise ValueError(
                f"Component inventories differ: {sum((candidate - rebuilt).values())} candidate-only, "
                f"{sum((rebuilt - candidate).values())} rebuild-only"
            )
        if candidate_hashes != rebuilt_hashes:
            raise ValueError("Component hashes differ")
        if candidate_edges != rebuilt_edges:
            raise ValueError("Component dependency graphs differ")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Binary SBOM check failed: {error}\n")
    print(f"Verified {sum(candidate.values())} binary SBOM components and "
          f"{sum(candidate_edges.values())} dependency edges")
    if args.binary is not None:
        print(f"Verified root file name against the library in "
              f"{sum((candidate_name, rebuilt_name))}/2 SBOM documents")
        print(f"Verified root SHA-256 against the library in "
              f"{sum((candidate_digest, rebuilt_digest))}/2 SBOM documents")


if __name__ == "__main__":
    main()
