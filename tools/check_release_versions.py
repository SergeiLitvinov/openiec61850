"""Reject a release tag that disagrees with a shipped package or local dependency."""

from pathlib import Path
import re
import sys
import tomllib
from xml.etree import ElementTree


def dependency_versions(directory, manifest, names):
    """Include target-specific dependencies even when the CI host is another OS."""
    sections = [("", manifest)]
    sections.extend((f"target.{target} ", values)
                    for target, values in manifest.get("target", {}).items())
    for scope, section in sections:
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            for dep, spec in section.get(kind, {}).items():
                if isinstance(spec, str):
                    spec = {"version": spec}
                if spec.get("package", dep) in names:
                    pin = spec.get("version", "")
                    yield f"{directory} {scope}{kind} {dep}", pin[1:] if pin.startswith("=") else None


def versions(root):
    def read(path):
        return tomllib.loads((root / path).read_text(encoding="utf-8"))

    members = read("Cargo.toml")["workspace"]["members"]
    packages = {name: read(f"{name}/Cargo.toml") for name in members}
    names = {m["package"]["name"] for m in packages.values()}
    locked = {item["name"]: item["version"] for item in read("Cargo.lock")["package"]
              if "source" not in item}
    for directory, manifest in packages.items():
        name = manifest["package"]["name"]
        yield directory, manifest["package"]["version"]
        yield f"Cargo.lock {name}", locked.get(name)
        yield from dependency_versions(directory, manifest, names)
    for file in ("CMakeLists.txt", "drivers/CMakeLists.txt"):
        text = (root / file).read_text(encoding="utf-8")
        match = re.search(r"(?im)^\s*project\(\w+\s+VERSION\s+([^\s)]+)", text)
        yield file, match[1] if match else None
    yield "Python", read("bindings/python/pyproject.toml")["project"]["version"]
    project = root / "bindings/dotnet/OpenIec61850/OpenIec61850.csproj"
    yield ".NET", ElementTree.parse(project).findtext("./PropertyGroup/Version")


def check(root, tag):
    if not tag.startswith("v") or len(tag) == 1:
        raise ValueError("Expected a v-prefixed release tag")
    errors = [f"{name}: {value!r}" for name, value in versions(root) if value != tag[1:]]
    if errors:
        raise ValueError(f"Version mismatch for {tag}: " + ", ".join(errors))


if __name__ == "__main__":
    try:
        check(Path(__file__).resolve().parents[1], sys.argv[1])
    except ValueError as error:
        sys.exit(str(error))
