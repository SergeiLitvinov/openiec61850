"""Package cargo-cyclonedx documents with checkout-independent workspace references."""
import argparse
import gzip
import io
import json
from pathlib import Path
import tarfile


def pack(root, metadata, target, epoch, output):
    graph = json.loads(metadata.read_text(encoding="utf-8"))
    members = set(graph["workspace_members"])
    packages = [p for p in graph["packages"] if p["id"] in members]
    refs = {p["id"]: "workspace:" + Path(p["manifest_path"]).parent.relative_to(root).as_posix()
            for p in packages}

    def reference(value):
        base, space, suffix = value.partition(" ")
        return refs.get(base, base) + space + suffix

    def normalize(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("ref", "bom-ref"):
                    node[key] = reference(value)
                elif key in ("dependsOn", "provides"):
                    node[key] = sorted(reference(ref) for ref in value)
                else:
                    normalize(value)
        elif isinstance(node, list):
            for value in node:
                normalize(value)

    paths = sorted(root.glob(f"crates/**/*{target}.cdx.json"))
    expected = {Path(p["manifest_path"]).parent for p in packages}
    if not paths or len(paths) != len(expected) or {p.parent for p in paths} != expected:
        raise ValueError("Expected exactly one generated SBOM per workspace member")
    with output.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT) as archive:
            for path in paths:
                doc = json.loads(path.read_text(encoding="utf-8"))
                normalize(doc)
                data = (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
                info = tarfile.TarInfo(path.relative_to(root).as_posix())
                info.mtime, info.size, info.mode = epoch, len(data), 0o644
                archive.addfile(info, io.BytesIO(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("target")
    parser.add_argument("epoch", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    pack(Path.cwd(), args.metadata, args.target, args.epoch, args.output)
