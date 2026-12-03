"""Make a Syft file scan reproducible while binding its root to the scanned bytes."""
import argparse
import hashlib
import json
from pathlib import Path


def normalize(path, binary):
    doc = json.loads(path.read_text(encoding="utf-8"))
    root = doc["metadata"]["component"]
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if (root["type"] != "file" or root["name"].replace("\\", "/").rsplit("/", 1)[-1] != binary.name
            or root["version"] != "sha256:" + digest):
        raise ValueError("Scanner root does not match the input file and SHA-256")
    hashes = root.setdefault("hashes", [])
    if any(h["content"].lower() != digest for h in hashes if h["alg"] == "SHA-256"):
        raise ValueError("Conflicting scanner SHA-256")
    if not any(h["alg"] == "SHA-256" for h in hashes):
        hashes.append({"alg": "SHA-256", "content": digest})
    root["name"] = binary.name
    doc.pop("serialNumber", None)
    doc["metadata"].pop("timestamp", None)
    path.write_bytes((json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    normalize(args.document, args.binary)
