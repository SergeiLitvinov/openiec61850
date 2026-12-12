"""Audit the installed native SDK against its locked source and generate a file-level CycloneDX BOM."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import tarfile
import tomllib

TOOLS = Path(__file__).resolve().parent


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def file_component(name, digest):
    return {"type": "file", "bom-ref": "file:" + name, "name": name,
            "hashes": [{"alg": "SHA-256", "content": digest}]}


def inspect_native(prefix, target):
    windows = target == "x86_64-pc-windows-gnu"
    apple = target == "aarch64-apple-darwin"
    if apple:
        macho = runpy.run_path(str(TOOLS / "macho_sdk.py"))
        shared = "lib/" + macho["DYLIB"]
        imports = macho["dependencies"](prefix / "lib")
    else:
        shared = "bin/openiec61850_ffi.dll" if windows else "lib/libopeniec61850_ffi.so"
        inspection = subprocess.check_output(["objdump", "-p", prefix / shared], encoding="utf-8")
        pattern = r"DLL Name:\s*(\S+)" if windows else r"^\s*NEEDED\s+(\S+)"
        imports = sorted({name.lower() if windows else name for name in re.findall(pattern, inspection, re.M)})
        if ("kernel32.dll" if windows else "libc.so.6") not in imports:
            raise ValueError("Cannot identify native runtime imports")
    static = "lib/libopeniec61850_ffi.a"
    members = subprocess.check_output(["ar", "t", prefix / static], encoding="utf-8").splitlines()
    objects = {match[1] for name in members if (match := re.match(r"^([\w]+)(?:-[0-9a-f]+)?\..*\.rcgu\.o$", name))}
    sqlite = any(n.endswith("sqlite3.o") for n in members)
    if sqlite != ("libsqlite3_sys" in objects) or (not apple and not sqlite):
        raise ValueError("Expected bundled SQLite object evidence")
    # Match rustc's LLVM version when reading archive members on Apple Silicon.
    nm = os.environ.get("OPENIEC61850_MACHO_NM", "nm") if apple else "nm"
    undefined = subprocess.check_output([nm, "-u", prefix / static], encoding="utf-8",
                                        stderr=None if apple else subprocess.DEVNULL)
    capture = sorted(set(re.findall(r"\bU\s+(?:__imp_)?(pcap_[a-zA-Z0-9_]+)", undefined)))
    if apple and re.search(r"\b_pcap_\w+", undefined):
        raise ValueError("Unexpected capture backend in hosted macOS SDK")
    capture_lib = "wpcap" if windows else "pcap"
    pc = (prefix / "lib/pkgconfig/openiec61850.pc").read_text()
    config = (prefix / "lib/cmake/OpenIEC61850/OpenIEC61850Config.cmake").read_text()
    findings = []
    if capture and not re.search(rf"^Libs\.private:.*\s-l{capture_lib}(?:\s|$)", pc, re.M):
        findings.append(f"pkg-config omits {capture_lib} required by static capture symbols")
    if capture and not re.search(rf"\b{capture_lib}\b", config):
        findings.append(f"CMake omits {capture_lib} required by static capture symbols")
    return shared, static, imports, members, objects, capture, findings


def registry_licenses(packages, locked):
    owners = {}
    rows = []
    workspace = {}
    attribution = []
    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        if not pkg["source"]:
            for target in pkg["targets"]:
                if "lib" in target["kind"] or "staticlib" in target["kind"]:
                    workspace[target["name"].replace("-", "_")] = pkg
            continue
        name, version = pkg["name"], pkg["version"]
        pin = locked[name, version, pkg["source"]]
        crate = Path(pkg["manifest_path"]).parent
        cached = crate.parents[2] / "cache" / crate.parent.name / (crate.name + ".crate")
        if sha(cached) != pin["checksum"] or not pkg["license"]:
            raise ValueError(f"Missing license or checksum mismatch: {crate.name}")
        originals = []
        with tarfile.open(cached) as bundle:
            package = tomllib.loads(bundle.extractfile(crate.name + "/Cargo.toml").read().decode())["package"]
            if (package["name"], package["version"], package.get("license")) != (name, version, pkg["license"]):
                raise ValueError(f"Registry manifest differs from license inventory: {crate.name}")
            attribution.append(f"\n=== {name} {version} | {pkg['license']} ===\n")
            for entry in sorted(bundle, key=lambda e: e.name):
                relative = entry.name.removeprefix(crate.name + "/")
                if entry.isfile() and re.match(r"^(licen[sc]e|notice|copying|copyright|unlicense)(?:$|[-.])",
                                                relative, re.I) and "/" not in relative:
                    originals.append(relative)
                    attribution.append(f"\n--- {relative} ---\n" + bundle.extractfile(entry).read().decode("utf-8-sig"))
            if not originals:
                attribution.append("No standalone top-level notice found in this registry archive.\n")
        ref = f"pkg:cargo/{name}@{version}"
        for target in pkg["targets"]:
            if "lib" in target["kind"]:
                owners.setdefault(target["name"].replace("-", "_"), []).append(ref)
        rows.append({"name": name, "version": version, "license": pkg["license"],
                     "registry_sha256": pin["checksum"], "purl": ref, "original_notices": originals})
    return workspace, owners, rows, attribution


def audit(prefix, metadata, source, archive, report, output, strict_linkage=False):
    record = json.loads(report.read_text(encoding="utf-8"))
    archive_hash = sha(archive)
    if record["archive_sha256"] != [archive_hash, archive_hash]:
        raise ValueError("Archive differs from the reproduced candidate")
    files = {p.relative_to(prefix).as_posix(): sha(p) for p in sorted(prefix.rglob("*")) if p.is_file()}
    if record["files"] != [files, files]:
        raise ValueError("Installed files differ from the reproduced candidate")
    rev = record["commit"]
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=source)
    if git("rev-parse", "HEAD").decode().strip() != rev or git("diff", "HEAD", "--name-only").strip():
        raise ValueError("Expected clean tracked sources at the SDK commit")
    notices = prefix / "share/licenses/openiec61850"
    for name in ("LICENSE-MIT", "LICENSE-APACHE"):
        if (notices / name).read_bytes() != git("show", f"{rev}:{name}"):
            raise ValueError(f"Project license differs from source: {name}")
    with tempfile.TemporaryDirectory() as tmp:
        expected = Path(tmp)
        runpy.run_path(str(TOOLS / "copy-release-native-notices.py"))["copy_notices"](
            metadata, source / "Cargo.lock", expected)
        def notice_files(directory):
            return {p.relative_to(directory): sha(p) for p in directory.rglob("*") if p.is_file()}
        if notice_files(expected) != notice_files(notices / "third-party"):
            raise ValueError("Native notices differ from verified registry archives")

    shared, static, imports, members, objects, capture, findings = inspect_native(prefix, record["target"])
    graph = json.loads(metadata.read_text(encoding="utf-8"))
    if Path(graph["workspace_root"]).resolve() != source.resolve():
        raise ValueError("Cargo metadata belongs to a different workspace")
    locked = {(p["name"], p["version"], p.get("source")): p for p in
              tomllib.loads(git("show", rev + ":Cargo.lock").decode())["package"]}
    workspace, owners, rows, attribution = registry_licenses(graph["packages"], locked)
    components = [file_component(n, h) for n, h in files.items()]

    # A Rust object name identifies a crate but cannot disambiguate two versions.
    linked = sorted({owners[n][0] for n in objects if len(owners.get(n, [])) == 1})
    for row in rows:
        if row["purl"] in linked:
            components.append({"type": "library", "bom-ref": row["purl"], "name": row["name"],
                               "version": row["version"], "purl": row["purl"],
                               "licenses": [{"expression": row["license"].replace("/", " OR ")}]})
    embedded = list(linked)
    for obj in sorted(objects):
        if len(owners.get(obj, [])) == 1:
            continue
        ref = "rust-object:" + obj
        item = {"type": "library", "bom-ref": ref, "name": obj}
        if obj in workspace:
            pkg = workspace[obj]
            item.update(name=pkg["name"], version=pkg["version"],
                        licenses=[{"expression": pkg["license"]}])
        elif obj in owners:
            item["properties"] = [{"name": "openiec61850:candidate-purl", "value": p}
                                  for p in sorted(owners[obj])]
        components.append(item)
        embedded.append(ref)
    if "libsqlite3_sys" in objects:
        components.append({"type": "library", "bom-ref": "native:sqlite3", "name": "SQLite",
                           "properties": [{"name": "openiec61850:archive-member", "value": n}
                                          for n in members if n.endswith("sqlite3.o")]})
        embedded.append("native:sqlite3")
    components.extend({"type": "library", "bom-ref": "runtime:" + n, "name": n} for n in imports)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": file_component(archive.name.removeprefix("1-").removeprefix("2-"), archive_hash)},
           "components": components}
    bom["dependencies"] = [
        {"ref": bom["metadata"]["component"]["bom-ref"], "dependsOn": ["file:" + n for n in files]},
        {"ref": "file:" + shared, "dependsOn": ["runtime:" + n for n in imports]},
        {"ref": "file:" + static, "dependsOn": embedded}]
    bom["metadata"]["component"]["licenses"] = [{"expression": workspace["openiec61850_ffi"]["license"]}]
    output.mkdir(parents=True, exist_ok=True)
    def write(name, data):
        (output / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write("sdk.cdx.json", bom)
    inventory = runpy.run_path(str(TOOLS / "check-release-binary-sbom.py"))["inventory"]
    _, checked_name, checked_hash = inventory(output / "sdk.cdx.json", bom["metadata"]["component"]["name"], archive_hash)
    if not (checked_name and checked_hash):
        raise ValueError("SBOM root does not identify the SDK archive")
    (output / "rust-attributions.txt").write_bytes("".join(attribution).encode("utf-8"))
    write("inventory.json", {"commit": rev, "target": record["target"], "resolved_registry": rows,
                            "direct_runtime": imports, "archive_object_crates": sorted(objects),
                            "static_capture_references": capture, "link_metadata_findings": findings,
                            "unmapped_or_ambiguous_objects": sorted(n for n in objects if len(owners.get(n, [])) != 1),
                            "linked_registry": linked})
    print(f"{record['target']}: {len(files)} SDK files, {len(imports)} direct runtime imports, "
          f"{len(linked)} registry crates identified in static objects, {len(rows)} registry licenses")
    if strict_linkage and findings:
        raise ValueError("; ".join(findings))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("prefix", "metadata", "source", "archive", "comparison", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    audit(args.prefix, args.metadata, args.source, args.archive, args.comparison, args.output)
