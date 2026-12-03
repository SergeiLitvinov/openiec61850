"""Regression tests for the release candidate's local validation tools."""

import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


TOOLS = Path(__file__).resolve().parents[1]
SOURCE_FILES = (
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
    "crates/openiec61850-ffi/Cargo.toml",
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
)
ASSET_SUFFIXES = (
    "build-environment.txt", "build-metadata.json", "linux-gnu.cdx.json", "linux-gnu.tar.gz",
    "native-linkage.txt", "rust-licenses.json", "rust-sboms.tar.gz", "source.tar.gz",
)
NOTES = """# v1.0.0
## Compatibility and standards
Bounded lab profile.
## Verification
Two verified peers.
## Security
[Security policy](../SECURITY.md)
## Limitations
Only the declared target.
## Support
Security support through: 2028-11-10
[Release procedure](../docs/DEVELOPMENT.md)
"""


class ReleaseTools(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_rust_consumer_lock_rejects_duplicate_external_identities(self):
        verifier = runpy.run_path(str(TOOLS / "check-release-rust-consumer.py"))
        lock = self.root / "Cargo.lock"
        entry = ('[[package]]\nname = "dep"\nversion = "1.0.0"\n'
                 'source = "registry+https://example.com/index"\nchecksum = "abc"\n')
        lock.write_text(entry, encoding="utf-8")
        self.assertEqual(len(verifier["external_packages"](lock)), 1)
        for duplicate in (entry, entry.replace("abc", "def")):
            lock.write_text(entry + duplicate, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Duplicate external package"):
                verifier["external_packages"](lock)

    def test_rust_consumer_metadata_requires_consistent_dependency_graph(self):
        verifier = runpy.run_path(str(TOOLS / "check-release-rust-consumer.py"))
        members = [f"crates/{name}" for name in sorted(verifier["DIRECT_CRATES"])]
        consumer = self.root / "examples/rust-consumer"
        consumer.mkdir(parents=True)
        (self.root / "Cargo.toml").write_text(
            f"[workspace]\nmembers = {json.dumps(members)}\n", encoding="utf-8",
        )
        for path in (self.root, consumer):
            (path / "Cargo.lock").write_text("package = []\n", encoding="utf-8")
        packages = []
        for member in ["examples/rust-consumer", *members]:
            manifest = self.root / member / "Cargo.toml"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.touch()
            packages.append({"id": member, "source": None, "manifest_path": str(manifest)})
        root = packages[0]["id"]
        nodes = [{"id": package["id"], "dependencies": [], "deps": []} for package in packages]
        nodes[0]["dependencies"] = members
        nodes[0]["deps"] = [{"pkg": member} for member in members]
        metadata = {
            "workspace_root": str(consumer), "workspace_members": [root],
            "packages": packages, "resolve": {"root": root, "nodes": nodes},
        }
        path = self.root / "metadata.json"
        for override, error in (
            ({}, None),
            ({"packages": packages + [packages[0]]}, "duplicate package IDs"),
            ({"resolve": {"root": root, "nodes": nodes[:-1]}}, "dependency graph disagree"),
            ({"resolve": {"root": root, "nodes": [
                {"id": root, "dependencies": [*members, "missing"]}, *nodes[1:],
            ]}}, "dependency graph disagree"),
            ({"resolve": {"root": root, "nodes": [
                {**nodes[0], "deps": nodes[0]["deps"][:-1]}, *nodes[1:],
            ]}}, "dependency edges disagree"),
        ):
            path.write_text(json.dumps({**metadata, **override}), encoding="utf-8")
            self.run_tool("check-release-rust-consumer.py", self.root, path, error=error)

    def run_tool(self, script, *args, error=None, cwd=None):
        result = subprocess.run(
            [sys.executable, str(TOOLS / script), *map(str, args)],
            capture_output=True,
            text=True,
            timeout=10,
            cwd=cwd,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(error, result.stderr)
        return result.stdout

    def write_archive(self, files, symbolic_link=False, directories=(), *, commit=None):
        archive = self.root / "source.tar.gz"
        headers = {"comment": commit} if commit is not None else {}
        with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT, pax_headers=headers) as bundle:
            for file in files:
                entry = tarfile.TarInfo(f"candidate/{file}")
                payload = (b'[workspace]\nmembers = ["crates/openiec61850-ffi"]\n'
                           if file == "Cargo.toml" else b"x")
                entry.size = len(payload)
                bundle.addfile(entry, io.BytesIO(payload))
            for directory in directories:
                entry = tarfile.TarInfo(f"candidate/{directory}")
                entry.type = tarfile.DIRTYPE
                bundle.addfile(entry)
            if symbolic_link:
                entry = tarfile.TarInfo("candidate/link")
                entry.type = tarfile.SYMTYPE
                entry.linkname = "Cargo.toml"
                bundle.addfile(entry)
        return archive

    def test_source_archive_layout(self):
        self.run_tool("check-release-source.py", self.write_archive(SOURCE_FILES), "candidate")
        for missing in ("drivers/include/openiec61850_driver.h",
                        "crates/openiec61850-server/examples/fixtures/demo.icd"):
            with self.subTest(missing=missing):
                files = [path for path in SOURCE_FILES if path != missing]
                self.run_tool("check-release-source.py", self.write_archive(files), "candidate",
                              error=f"Required source files missing: {missing}")
        commit = "a" * 40
        self.run_tool("check-release-source.py", self.write_archive(SOURCE_FILES),
                      "candidate", "--commit", commit, error="Git commit marker differs")
        archive = self.write_archive(SOURCE_FILES, commit=commit)
        self.run_tool("check-release-source.py", archive, "candidate", "--commit", commit)
        self.run_tool("check-release-source.py", archive, "candidate", "--commit", "b" * 40,
                      error="Git commit marker differs")
        for path, error in (
            (".standards/reference.zip", "Local or external material"),
            ("vendor/.standards/reference.zip", "Local or external material"),
            ("fixtures/IEC61850_Developer_Pack_2026/spec.pdf", "Local or external material"),
            ("bindings/dotnet/Smoke/OBJ/generated.cs", "Local or external material"),
            ("bindings/python/openiec61850.egg-info/PKG-INFO", "Local or external material"),
            ("fuzz/corpus/test/input", "Local or external material"),
            ("tools/__pycache__/helper.pyc", "Local or external material"),
            ("docs/fixtures/coverage.profraw", "Local or external material"),
            ("cargo.lock", "Duplicate archive path"),
            ("../outside", "Unexpected archive path"),
            ("docs/Guide. /intro.md", "Unexpected archive path"),
            ("docs/AUX.txt", "Unexpected archive path"),
            ("docs/guide.md:stream", "Unexpected archive path"),
            ("docs/guide\n.md", "Unexpected archive path"),
        ):
            with self.subTest(path=path):
                self.run_tool("check-release-source.py", self.write_archive((*SOURCE_FILES, path)),
                              "candidate", error=error)
        self.run_tool(
            "check-release-source.py",
            self.write_archive((*SOURCE_FILES, "crates/openiec61850-scl/src/bin/scl-tool.rs")),
            "candidate",
        )
        self.run_tool("check-release-source.py", self.write_archive(SOURCE_FILES, symbolic_link=True),
                      "candidate", error="Unexpected archive entry type")
        for name in ("LICENSE-MIT", "bindings/python/tests/test_sntp.py", "crates/openiec61850-ffi/Cargo.toml",
                     "crates/openiec61850-ffi/tests/sntp_driver.c",
                     "crates/openiec61850-scl/tests/fixtures/v1/ed2_2.cid"):
            missing = tuple(file for file in SOURCE_FILES if file != name)
            self.run_tool("check-release-source.py", self.write_archive(missing),
                          "candidate", error=f"Required source files missing: {name}")

    def test_rust_sbom_archive_requires_one_matching_document_per_crate(self):
        target = "x86_64-unknown-linux-gnu"
        metadata = self.root / "metadata.json"
        metadata.write_text(json.dumps({
            "workspace_root": str(self.root),
            "workspace_members": ["alpha", "beta"],
            "packages": [
                {"id": name, "name": name, "version": "1.0.0",
                 "manifest_path": str(self.root / "crates" / name / "Cargo.toml")}
                for name in ("alpha", "beta")
            ],
        }), encoding="utf-8")
        archive = self.root / "sboms.tar.gz"
        for entries, error in [
            ([("alpha", "alpha"), ("beta", "beta")], None),
            ([("alpha", "alpha")], "Missing workspace SBOMs"),
            ([("alpha", "alpha"), ("alpha", "alpha")], "Unexpected or duplicate"),
            ([("alpha", "beta"), ("beta", "beta")], "crate identity mismatch"),
        ]:
            with self.subTest(entries=entries), tarfile.open(archive, "w:gz") as bundle:
                for directory, name in entries:
                    payload = json.dumps({
                        "bomFormat": "CycloneDX", "specVersion": "1.5",
                        "metadata": {"component": {"name": name, "version": "1.0.0"}},
                    }).encode("utf-8")
                    entry = tarfile.TarInfo(f"crates/{directory}/bom-{target}.cdx.json")
                    entry.size = len(payload)
                    bundle.addfile(entry, io.BytesIO(payload))
            self.run_tool("check-release-rust-sboms.py", archive, metadata, target, error=error)

    def test_source_archive_rejects_conflicting_implicit_directories(self):
        self.run_tool("check-release-source.py",
                      self.write_archive(SOURCE_FILES, directories=("crates", "examples")),
                      "candidate")
        for pair in (
            ("docs/Guide/one.md", "docs/guide/two.md"),
            ("docs/Café/one.md", "docs/Cafe\u0301/two.md"),
            ("docs/config", "docs/config/readme.md"),
        ):
            for paths in (pair, pair[::-1]):
                with self.subTest(paths=paths):
                    self.run_tool("check-release-source.py",
                                  self.write_archive((*SOURCE_FILES, *paths)), "candidate",
                                  error="Conflicting archive path")

    def write_checksums(self, names, directory=None):
        if directory is None:
            directory = self.root
        manifest = "".join(
            f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n"
            for name in names
        ).encode("ascii")
        (directory / "SHA256SUMS").write_bytes(manifest)
        return hashlib.sha256(manifest).hexdigest()

    def test_release_assets_require_original_verified_manifest(self):
        label = "1.0.0-rc.1+build"
        names = [f"open-libiec61850-{label}-{suffix}" for suffix in ASSET_SUFFIXES]
        names.extend(("RELEASE_NOTES.md", "provenance.sigstore.json", "sbom.sigstore.json"))
        for name in names:
            (self.root / name).write_bytes(name.encode("ascii"))
        verified = self.write_checksums(names)
        args = (self.root, label, "--tagged", "true", "--attestations", "true")
        self.run_tool("check-release-assets.py", *args, "--expected-manifest-sha256", verified)

        asset = self.root / names[0]
        asset.write_bytes(b"changed after verification")
        self.run_tool("check-release-assets.py", *args, error="Checksum mismatch")
        self.write_checksums(names)
        self.run_tool("check-release-assets.py", *args, "--expected-manifest-sha256", verified,
                      error="Checksum manifest differs from the verified candidate")

    def test_release_assets_bind_archived_sdk_library_to_build_metadata(self):
        label = "snapshot-abcdef123456"
        stem = f"open-libiec61850-{label}"
        names = [f"{stem}-{suffix}" for suffix in ASSET_SUFFIXES]
        for name in names:
            (self.root / name).touch()
        metadata = self.root / f"{stem}-build-metadata.json"
        bundle = f"{stem}-linux-gnu"
        binary = b"shared library"
        digest = hashlib.sha256(binary).hexdigest()
        metadata.write_text(json.dumps({"binary_sha256": digest}),
                            encoding="utf-8")
        sbom = self.root / f"{bundle}.cdx.json"
        sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
        args = (self.root, label, "--check-sdk-binary")
        for contents, error in (
            ([binary], None),
            ([b"different"], "SDK library SHA-256 differs from build metadata"),
            ([], "SDK library is missing"),
            ([binary, binary], "Duplicate or non-regular SDK library"),
        ):
            with self.subTest(error=error):
                with tarfile.open(self.root / f"{bundle}.tar.gz", "w:gz") as archive:
                    for content in contents:
                        member = tarfile.TarInfo(f"{bundle}/lib/libopeniec61850_ffi.so")
                        member.size = len(content)
                        archive.addfile(member, io.BytesIO(content))
                self.write_checksums(names)
                self.run_tool("check-release-assets.py", *args, error=error)

        with tarfile.open(self.root / f"{bundle}.tar.gz", "w:gz") as archive:
            member = tarfile.TarInfo(f"{bundle}/lib/libopeniec61850_ffi.so")
            member.size = len(binary)
            archive.addfile(member, io.BytesIO(binary))
        for name, content, error in (
            ("scan/libopeniec61850_ffi.so", digest.upper(), None),
            ("other.so", digest, "Binary SBOM root file name differs"),
            ("libopeniec61850_ffi.so", "0" * 64, "Binary SBOM root SHA-256 differs"),
        ):
            with self.subTest(name=name, error=error):
                sbom.write_text(json.dumps({
                    "bomFormat": "CycloneDX",
                    "metadata": {"component": {
                        "type": "file", "name": name,
                        "hashes": [{"alg": "SHA-256", "content": content}],
                    }},
                }), encoding="utf-8")
                self.write_checksums(names)
                self.run_tool("check-release-assets.py", *args, error=error)

        with tarfile.open(self.root / f"{bundle}.tar.gz", "w:gz") as archive:
            archive.addfile(member, io.BytesIO(binary))
            alias = tarfile.TarInfo(f"{bundle}/lib/./libopeniec61850_ffi.so")
            alias.size = len(binary)
            archive.addfile(alias, io.BytesIO(binary))
        self.write_checksums(names)
        self.run_tool("check-release-assets.py", *args, error="Non-canonical SDK library path")

    def test_release_assets_require_flat_exact_inventory(self):
        label = "snapshot-abcdef123456"
        names = [f"open-libiec61850-{label}-{suffix}" for suffix in ASSET_SUFFIXES]
        for name in names:
            (self.root / name).write_bytes(b"fixture")
        self.write_checksums(names)
        self.run_tool("check-release-assets.py", self.root, label)

        extra = self.root / "unlisted"
        extra.mkdir()
        self.run_tool("check-release-assets.py", self.root, label, error="Non-regular release asset")
        extra.rmdir()
        extra.write_bytes(b"unlisted")
        self.run_tool("check-release-assets.py", self.root, label, error="Release inventory mismatch")
        extra.unlink()

        # The two equal-length names keep the malformed manifest within the expected size.
        same_length = [name for name in names if name.endswith(("rust-licenses.json",
                                                                 "linux-gnu.cdx.json"))]
        first, second = same_length
        self.assertEqual(len(first), len(second))
        self.write_checksums([first if name == second else name for name in names])
        self.run_tool("check-release-assets.py", self.root, label, error="duplicate checksum entry")

        (self.root / names[-1]).unlink()
        self.write_checksums(names[:-1])
        self.run_tool("check-release-assets.py", self.root, label, error="Release inventory mismatch")

    def test_github_draft_and_publication_match_the_verified_candidate(self):
        for label, prerelease in (("1.0.0-rc.1", True), ("1.0.0+build-local", False)):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                payload = directory / "payload"
                payload.mkdir()
                names = [f"open-libiec61850-{label}-{suffix}" for suffix in ASSET_SUFFIXES]
                names.extend(("RELEASE_NOTES.md", "provenance.sigstore.json", "sbom.sigstore.json"))
                for name in names:
                    (payload / name).write_bytes(NOTES.encode("utf-8") if name == "RELEASE_NOTES.md"
                                                 else name.encode("ascii"))

                def checksum(name):
                    return hashlib.sha256((payload / name).read_bytes()).hexdigest()

                manifest = "".join(f"{checksum(name)}  {name}\n" for name in names)
                (payload / "SHA256SUMS").write_bytes(manifest.encode("ascii"))
                assets = [
                    {"id": asset_id, "name": name, "state": "uploaded", "size": (payload / name).stat().st_size,
                     "digest": f"sha256:{checksum(name)}"}
                    for asset_id, name in enumerate((*names, "SHA256SUMS"), start=1)
                ]
                asset_ids = {asset["name"]: asset["id"] for asset in assets}
                metadata = {
                    "id": 42, "tag_name": f"v{label}", "name": f"open-libiec61850 v{label}",
                    "draft": True, "immutable": False, "prerelease": prerelease,
                    "body": NOTES.rstrip("\n"), "assets": assets,
                }
                response = directory / "release.json"

                def verify(state, error=None, **changes):
                    response.write_text(json.dumps({**metadata, **changes}), encoding="utf-8")
                    self.run_tool(
                        "check-release-assets.py", payload, label, "--tagged", "true",
                        "--attestations", "true", "--expected-manifest-sha256", checksum("SHA256SUMS"),
                        "--github-release", response, "--release-state", state,
                        "--expected-release-id", "42",
                        "--expected-asset-ids", json.dumps(asset_ids), error=error,
                    )

                verify("draft")
                response.write_text(
                    json.dumps(metadata).replace('"id": 42', '"id": 43, "id": 42', 1),
                    encoding="utf-8",
                )
                self.run_tool(
                    "check-release-assets.py", payload, label, "--tagged", "true",
                    "--attestations", "true", "--expected-manifest-sha256", checksum("SHA256SUMS"),
                    "--github-release", response, "--release-state", "draft",
                    "--expected-release-id", "42", "--expected-asset-ids", json.dumps(asset_ids),
                    error="Duplicate JSON field",
                )
                verify("draft", "Unexpected GitHub draft release metadata", id=43)
                verify("draft", "Unexpected GitHub draft release metadata", id="42")
                verify("draft", "Unexpected GitHub draft release metadata", draft=False)
                verify("draft", "Unexpected GitHub draft release metadata", prerelease=not prerelease)
                verify("draft", "GitHub release body differs", body="different notes")
                verify("draft", "inventory is incomplete", assets=assets[:-1])
                verify("draft", "Unexpected or duplicate", assets=[*assets, assets[0]])
                verify("draft", "asset ID differs",
                       assets=[*assets[:-1], {**assets[-1], "id": 100}])
                for changes in ({"digest": None}, {"digest": "sha256:" + "0" * 64},
                                {"state": "starter"}, {"size": 0},
                                {"size": float(assets[-1]["size"])}):
                    verify("draft", "asset differs from the candidate",
                           assets=[*assets[:-1], {**assets[-1], **changes}])
                verify("published", "Unexpected GitHub published release metadata", draft=False)
                verify("published", draft=False, immutable=True)
                verify("published", "asset ID differs", draft=False, immutable=True,
                       assets=[*assets[:-1], {**assets[-1], "id": str(assets[-1]["id"])}])
                verify("published", "Unexpected GitHub published release metadata",
                       draft=False, immutable=True, id=43)

    def test_release_sdk_compares_contents_types_and_permissions(self):
        installed = self.root / "installed"
        for directory in ("lib", "include", "share"):
            (installed / directory).mkdir(parents=True)
        header = installed / "include/openiec61850.h"
        header.write_bytes(b"header")
        library = installed / "lib/libopeniec61850_ffi.so"
        library.write_bytes(b"library")
        (installed / "share/LICENSE").write_bytes(b"notice")
        guide = installed / "docs/USER_GUIDE.md"
        guide.parent.mkdir()
        guide.write_bytes(b"candidate guide")
        archive = self.root / "sdk.tar.gz"
        args = (archive, "candidate-sdk", installed)

        def pack(transform=lambda member: member):
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.add(installed, arcname="candidate-sdk", filter=transform)

        pack()
        self.run_tool("check-release-sdk.py", *args)
        self.run_tool("check-release-sdk.py", *args, "--linux-release",
                      error="Required Linux SDK files missing")
        def normalize(member):
            member.uid = member.gid = 0
            member.mtime = 123
            return member

        pack(normalize)
        self.run_tool("check-release-sdk.py", *args, "--epoch", "123")
        self.run_tool("check-release-sdk.py", *args, "--epoch", "124",
                      error="SDK archive ownership or timestamp differs")
        library.write_bytes(b"changed")
        self.run_tool("check-release-sdk.py", *args, error="SDK file contents differ")
        library.write_bytes(b"library")

        guide.write_bytes(b"guide from another revision")
        self.run_tool("check-release-sdk.py", *args, error="SDK file size differs: 'docs/USER_GUIDE.md'")
        guide.write_bytes(b"candidate guide")

        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(installed, arcname="candidate-sdk")
            extra = tarfile.TarInfo("candidate-sdk/UNEXPECTED.md")
            bundle.addfile(extra)
        self.run_tool("check-release-sdk.py", *args, error="Unexpected SDK entry: 'UNEXPECTED.md'")

        pack(lambda member: None if member.name == "candidate-sdk/docs" else member)
        self.run_tool("check-release-sdk.py", *args, error="SDK entries missing from archive")

        def change_header(member):
            if member.name.endswith("/openiec61850.h"):
                member.mode ^= 0o100
            return member

        pack(change_header)
        self.run_tool("check-release-sdk.py", *args, error="SDK permissions differ")

        def link_header(member):
            if member.name.endswith("/openiec61850.h"):
                member.type = tarfile.SYMTYPE
                member.linkname = "../lib/libopeniec61850_ffi.so"
                member.size = 0
            return member

        pack(link_header)
        self.run_tool("check-release-sdk.py", *args, error="Unexpected SDK archive entry type")

        pack()
        extra = installed / "share/extra"
        extra.mkdir()
        self.run_tool("check-release-sdk.py", *args, error="SDK entries missing from archive")
        extra.rmdir()
        header.unlink()
        self.run_tool("check-release-sdk.py", *args, error="Unexpected SDK entry")

    def test_release_sdk_archive_reproduces_bytes_in_independent_installations(self):
        bash = shutil.which("bash")
        tar = shutil.which("tar")
        if not bash or not tar:
            self.skipTest("requires Bash and GNU tar")
        version = subprocess.run([tar, "--version"], capture_output=True, check=False, timeout=10)
        if b"GNU tar" not in version.stdout:
            self.skipTest("requires GNU tar")

        bundle = "open-libiec61850-snapshot-linux-gnu"
        epoch = "1700000000"
        first = self.root / "candidate"
        second = self.root / "rebuild"
        sdk_contract = runpy.run_path(str(TOOLS / "check-release-sdk.py"))["LINUX_RELEASE_FILES"]
        payloads = sorted(sdk_contract)
        for parent, order, mtime in (
            (first, payloads, 1600000000),
            (second, reversed(payloads), 1800000000),
        ):
            for name in order:
                path = parent / bundle / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name, encoding="utf-8")
                os.utime(path, (mtime, mtime))
                os.utime(path.parent, (mtime, mtime))

        def pack(parent):
            return subprocess.check_output(
                [bash, (TOOLS / "pack-release-sdk.sh").as_posix(), parent.as_posix(), bundle, epoch],
                timeout=10,
            )

        published = pack(first)
        self.assertEqual(published, pack(second))
        stem = "open-libiec61850-snapshot"
        assets = self.root / "dist"
        assets.mkdir()
        names = [f"{stem}-{suffix}" for suffix in ASSET_SUFFIXES]
        for name in names:
            (assets / name).touch()
        archive = assets / f"{bundle}.tar.gz"
        archive.write_bytes(published)
        library = second / bundle / "lib/libopeniec61850_ffi.so"
        digest = hashlib.sha256(library.read_bytes()).hexdigest()
        (assets / f"{stem}-build-metadata.json").write_text(
            json.dumps({"binary_sha256": digest}), encoding="utf-8",
        )
        (assets / f"{bundle}.cdx.json").write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {
                "type": "file", "name": library.name,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }},
        }), encoding="utf-8")
        self.write_checksums(names, assets)
        self.run_tool("check-release-assets.py", assets, "snapshot", "--check-sdk-binary")
        with tarfile.open(archive, "r:gz") as packed:
            for member in packed:
                self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, int(epoch)))
        # MSYS tar and native Windows Python expose different permission bits.
        # Run the installation mode comparison on the POSIX release host.
        if os.name != "nt":
            self.run_tool("check-release-sdk.py", archive, bundle, second / bundle,
                          "--epoch", epoch, "--linux-release")
            self.run_tool("check-release-sdk.py", archive, bundle, second / bundle, "--epoch", "0",
                          error="SDK archive ownership or timestamp differs")
        (second / bundle / "docs/USER_GUIDE.md").write_bytes(b"unexpected revision")
        self.assertNotEqual(published, pack(second))
        library.write_bytes(b"different library")
        archive.write_bytes(pack(second))
        self.write_checksums(names, assets)
        self.run_tool("check-release-assets.py", assets, "snapshot", "--check-sdk-binary",
                      error="SDK library SHA-256 differs from build metadata")

    def test_binary_sbom_compares_component_identities_and_multiplicity(self):
        candidate = self.root / "candidate.json"
        rebuilt = self.root / "rebuilt.json"
        library = {"type": "library", "name": "lib", "version": "1", "purl": "pkg:generic/lib@1"}
        other = {"type": "library", "name": "other"}

        def write(path, components, **fields):
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components, **fields}),
                            encoding="utf-8")

        write(candidate, [library, other])
        write(rebuilt, [other, {**library, "bom-ref": "independent"}])
        self.run_tool("check-release-binary-sbom.py", candidate, rebuilt)
        for components, error in (
            ([other, library, library], "Component inventories differ"),
            ([other, {**library, "version": "2"}], "Component inventories differ"),
            ([{"name": "lib"}], "Invalid component identity"),
            (None, "Expected a component array"),
        ):
            with self.subTest(components=components):
                write(rebuilt, components)
                self.run_tool("check-release-binary-sbom.py", candidate, rebuilt, error=error)
        write(candidate, [{**library, "components": [other]}])
        write(rebuilt, [{**library, "components": [{**other, "bom-ref": "rebuilt"}]}])
        self.run_tool("check-release-binary-sbom.py", candidate, rebuilt)
        for components, error in (
            ([library, other], "Component inventories differ"),
            ([{**library, "components": [{**other, "version": "2"}]}], "Component inventories differ"),
            ([{**library, "components": None}], "Expected a nested component array"),
        ):
            with self.subTest(components=components):
                write(rebuilt, components)
                self.run_tool("check-release-binary-sbom.py", candidate, rebuilt, error=error)

        root = {
            "type": "file", "name": "target/lib.so", "components": [library],
            "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
        }
        write(candidate, [], metadata={"component": root})
        write(rebuilt, [], metadata={"component": {**root, "name": "rebuilt/target/lib.so"}})
        self.run_tool("check-release-binary-sbom.py", candidate, rebuilt)
        write(rebuilt, [], metadata={"component": {**root, "components": []}})
        self.run_tool("check-release-binary-sbom.py", candidate, rebuilt,
                      error="Component inventories differ")
        for digest, error in (("AB" * 32, None), ("cd" * 32, "Component hashes differ"),
                              ("invalid", "Invalid component hash"),
                              ("ab", "Invalid SHA-256 component hash width")):
            with self.subTest(digest=digest):
                write(rebuilt, [], metadata={"component": {
                    **root, "hashes": [{"alg": "SHA-256", "content": digest}],
                }})
                self.run_tool("check-release-binary-sbom.py", candidate, rebuilt, error=error)

    def test_binary_sbom_checks_declared_root_digest_against_binary(self):
        binary = self.root / "lib.so"
        binary.write_bytes(b"library")
        sbom = self.root / "binary.json"
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {
                "type": "file", "name": binary.name,
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(b"library").hexdigest()}],
            }},
        }), encoding="utf-8")
        self.run_tool("check-release-binary-sbom.py", sbom, sbom, "--binary", binary)
        binary.write_bytes(b"changed")
        self.run_tool("check-release-binary-sbom.py", sbom, sbom, "--binary", binary,
                      error="Root SHA-256 differs from the library")
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"type": "file", "name": "other.so"}},
        }), encoding="utf-8")
        self.run_tool("check-release-binary-sbom.py", sbom, sbom, "--binary", binary,
                      error="Root file name differs from the library")
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"type": "file", "name": "scan/lib.so"}},
        }), encoding="utf-8")
        result = self.run_tool("check-release-binary-sbom.py", sbom, sbom, "--binary", binary)
        self.assertIn("Verified root file name against the library in 2/2 SBOM documents", result)
        self.assertIn("Verified root SHA-256 against the library in 0/2 SBOM documents", result)
        sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
        result = self.run_tool("check-release-binary-sbom.py", sbom, sbom, "--binary", binary)
        self.assertIn("Verified root file name against the library in 0/2 SBOM documents", result)
        sbom.write_text(
            '{"bomFormat":"CycloneDX","metadata":{"component":{"type":"file",'
            '"name":"lib.so","hashes":[],"hashes":[]}}}', encoding="utf-8",
        )
        self.run_tool("check-release-binary-sbom.py", sbom, sbom, "--binary", binary,
                      error="Duplicate JSON field: hashes")

    def test_binary_sbom_compares_dependency_edges_across_reference_ids(self):
        candidate = self.root / "candidate.json"
        rebuilt = self.root / "rebuilt.json"

        def write(path, prefix, target):
            document = {
                "bomFormat": "CycloneDX",
                "components": [
                    {"type": "library", "name": name, "bom-ref": prefix + name}
                    for name in ("main", "one", "two")
                ],
                "dependencies": [{"ref": prefix + "main", "dependsOn": [prefix + target]}],
            }
            path.write_text(json.dumps(document), encoding="utf-8")

        write(candidate, "original-", "one")
        for target, error in (
            ("one", None),
            ("two", "Component dependency graphs differ"),
            ("missing", "Unknown or duplicate dependency target"),
        ):
            with self.subTest(target=target):
                write(rebuilt, "rebuilt-", target)
                self.run_tool("check-release-binary-sbom.py", candidate, rebuilt, error=error)
        write(rebuilt, "rebuilt-", "one")
        document = json.loads(rebuilt.read_text(encoding="utf-8"))
        document["components"].append({"type": "library", "name": "one", "bom-ref": "second-one"})
        rebuilt.write_text(json.dumps(document), encoding="utf-8")
        self.run_tool("check-release-binary-sbom.py", rebuilt, rebuilt,
                      error="Ambiguous component identity in dependency graph")

    def test_release_notes(self):
        path = self.root / "notes.md"
        for tag, notes, error in (
            ("v1.0.0", NOTES, None),
            ("v1.0.0", NOTES.replace("2028-11-10", "2028-02-30"), "Release notes check failed"),
            ("v1.0.0", NOTES.replace("Two verified peers.", "- TODO"), "unfinished section: Verification"),
            ("v1.0.0", NOTES.replace("../SECURITY.md", "other.md"), "Missing link"),
            ("v1.0.0-rc.1", NOTES.replace("# v1.0.0", "# v1.0.0-rc.1").replace(
                "Security support through: 2028-11-10", "No prerelease support."), None),
        ):
            with self.subTest(tag=tag, error=error):
                path.write_text(notes, encoding="utf-8")
                self.run_tool("check-release-notes.py", tag, path, error=error)

    def test_release_docs_use_committed_bytes_and_pin_relative_links(self):
        source = self.root / "repo"
        source.mkdir()
        git = ["git", "-C", str(source)]
        subprocess.run([*git, "init", "-q"], check=True)
        (source / "docs").mkdir()
        (source / "release-notes").mkdir()
        (source / "README.md").write_text(
            '[Guide](docs/DEVELOPMENT.md#releases)\n'
            '[proof]: <docs/peer report.md> "Peer evidence"\n'
            '[Docs tree](docs/)\n'
            '[Other](https://example.test/other)\n'
            '```markdown\n[Example](untracked.md)\n```\n', encoding="utf-8")
        (source / "SECURITY.md").write_text("## Policy\n", encoding="utf-8")
        (source / "docs/DEVELOPMENT.md").write_text("## Releases\n", encoding="utf-8")
        (source / "docs/USER_GUIDE.md").write_text(
            "# User guide\n\n[Example source](peer%20report.md)\n", encoding="utf-8")
        (source / "docs/peer report.md").write_text("## Evidence\n", encoding="utf-8")
        (source / "release-notes/v1.0.0.md").write_text(NOTES, encoding="utf-8")

        def commit():
            subprocess.run([*git, "add", "."], check=True)
            subprocess.run([*git, "-c", "user.name=Test", "-c", "user.email=test@example.test",
                            "commit", "-qm", "fixture", "--no-gpg-sign"], check=True)
            return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()

        original = commit()
        (source / "README.md").write_text("Working copy replacement\n", encoding="utf-8")
        (source / "docs/USER_GUIDE.md").write_text("Working copy replacement\n", encoding="utf-8")
        sdk = self.root / "sdk"
        notes = self.root / "RELEASE_NOTES.md"
        self.run_tool("prepare-release-docs.py", original, "org/library", sdk, notes,
                      "--tag", "v1.0.0", cwd=source)
        base = "https://github.com/org/library"
        rendered = (sdk / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{base}/blob/{original}/docs/DEVELOPMENT.md#releases", rendered)
        self.assertIn(f'[proof]: {base}/blob/{original}/docs/peer%20report.md "Peer evidence"', rendered)
        self.assertIn(f"{base}/tree/{original}/docs", rendered)
        self.assertIn("[Other](https://example.test/other)", rendered)
        self.assertIn("[Example](untracked.md)", rendered)
        self.assertNotIn("Working copy replacement", rendered)
        self.assertEqual((sdk / "docs/USER_GUIDE.md").read_text(encoding="utf-8"),
                         f"# User guide\n\n[Example source]({base}/blob/{original}/docs/peer%20report.md)\n")
        self.assertIn(f"{base}/blob/{original}/SECURITY.md", notes.read_text(encoding="utf-8"))

        verify = ("prepare-release-docs.py", original, "org/library", sdk, notes, "--tag", "v1.0.0", "--check")
        self.assertIn("Verified 5 release documents", self.run_tool(*verify, cwd=source))
        changed = notes.read_bytes().replace(b"\n", b"\r\n")
        notes.write_bytes(changed)
        self.run_tool(*verify, cwd=source, error="Release document differs")
        self.assertEqual(notes.read_bytes(), changed)
        guide = sdk / "docs/USER_GUIDE.md"
        guide.unlink()
        self.run_tool(*verify, cwd=source, error="Missing release document")
        self.assertFalse(guide.exists())

        (source / "docs/DEVELOPMENT.md").write_text("[Missing](untracked.md)\n", encoding="utf-8")
        broken = commit()
        (source / "docs/untracked.md").write_text("Available only in checkout\n", encoding="utf-8")
        rejected = self.root / "rejected"
        self.run_tool("prepare-release-docs.py", broken, "org/library", rejected, notes,
                      cwd=source, error="link target absent")
        self.assertFalse(rejected.exists())

    def test_native_notices_copy_exact_bytes_and_require_originals(self):
        notices = {
            "ring": ("LICENSE", "LICENSE-BoringSSL", "LICENSE-other-bits",
                     "src/polyfill/once_cell/LICENSE-APACHE", "src/polyfill/once_cell/LICENSE-MIT",
                     "third_party/fiat/LICENSE"),
            "libsqlite3-sys": ("LICENSE",),
        }
        packages = []
        expected = {}
        lock_entries = []
        registry = self.root / "registry"
        cache = registry / "cache" / "index"
        cache.mkdir(parents=True)
        registry_source = "registry+https://github.com/rust-lang/crates.io-index"
        for name, files in notices.items():
            package_dir = f"{name}-0.1.0"
            source = registry / "src" / "index" / package_dir
            packages.append({"name": name, "version": "0.1.0", "manifest_path": str(source / "Cargo.toml"),
                             "source": registry_source})
            archive = cache / f"{package_dir}.crate"
            with tarfile.open(archive, "w:gz") as bundle:
                for file in files:
                    path = source / file
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"modified extracted copy")
                    payload = f"{name} {file}\r\n".encode()
                    relative = f"{package_dir}/{file}"
                    entry = tarfile.TarInfo(relative)
                    entry.size = len(payload)
                    bundle.addfile(entry, io.BytesIO(payload))
                    expected[relative] = payload
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            lock_entries.append(
                f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n'
                f'source = "{registry_source}"\nchecksum = "{checksum}"\n'
            )
        metadata = self.root / "cargo.json"
        metadata.write_text(json.dumps({"packages": packages}), encoding="utf-8")
        lockfile = self.root / "Cargo.lock"
        lockfile.write_text("\n".join(lock_entries), encoding="utf-8")
        output = self.root / "notices"
        self.run_tool("copy-release-native-notices.py", metadata, lockfile, output)
        self.assertEqual({file.relative_to(output).as_posix(): file.read_bytes()
                          for file in output.rglob("*") if file.is_file()}, expected)
        archive = cache / "libsqlite3-sys-0.1.0.crate"
        with tarfile.open(archive, "w:gz"):
            pass
        rejected = self.root / "rejected"
        self.run_tool("copy-release-native-notices.py", metadata, lockfile, rejected,
                      error="Registry archive differs from Cargo.lock")
        self.assertFalse(rejected.exists())
        checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
        first, second = lock_entries
        lockfile.write_text(first + second.rsplit('checksum = ', 1)[0]
                            + f'checksum = "{checksum}"\n', encoding="utf-8")
        self.run_tool("copy-release-native-notices.py", metadata, lockfile, rejected,
                      error="Missing original notices")
        self.assertFalse(rejected.exists())

    def test_binary_scan_reproduces_and_rejects_substituted_input(self):
        normalize = runpy.run_path(str(TOOLS / "normalize-release-scan.py"))["normalize"]
        binary = self.root / "library"
        binary.write_bytes(b"test SDK")
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        outputs = []
        for i in range(2):
            path = self.root / f"scan-{i}.json"
            path.write_text(json.dumps({"serialNumber": str(i), "metadata": {
                "timestamp": str(i), "component": {"type": "file", "name": f"stage-{i}/library",
                                                  "version": "sha256:" + digest}}}))
            normalize(path, binary)
            outputs.append(path.read_bytes())
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(json.loads(outputs[0])["metadata"]["component"]["hashes"][0]["content"], digest)
        binary.write_bytes(b"different SDK")
        with self.assertRaises(ValueError):
            normalize(path, binary)
        self.assertEqual(path.read_bytes(), outputs[1])

    def test_workspace_sbom_archive_preserves_edges_across_checkout_paths(self):
        pack = runpy.run_path(str(TOOLS / "pack-release-rust-sboms.py"))["pack"]
        archives = []
        for label in ("first", "second"):
            root = self.root / label
            crate = root / "crates" / "fixture"
            crate.mkdir(parents=True)
            ref = "path+" + crate.as_uri() + "#fixture@1"
            child = ref + " bin-target-0"
            manifest = root / "metadata.json"
            manifest.write_text(json.dumps({"workspace_members": [ref], "packages": [
                {"id": ref, "manifest_path": str(crate / "Cargo.toml")}]}))
            (crate / "fixture-target.cdx.json").write_text(json.dumps({
                "metadata": {"component": {"bom-ref": ref}},
                "components": [{"bom-ref": child}],
                "dependencies": [{"ref": ref, "dependsOn": [child]}]}))
            archive = root / "sboms.tar.gz"
            pack(root, manifest, "target", 123, archive)
            archives.append(archive.read_bytes())
            with tarfile.open(archive) as bundle:
                doc = json.load(bundle.extractfile("crates/fixture/fixture-target.cdx.json"))
            self.assertEqual(doc["dependencies"], [{"ref": doc["metadata"]["component"]["bom-ref"],
                                                   "dependsOn": [doc["components"][0]["bom-ref"]]}])
        self.assertEqual(*archives)

    def test_downloaded_release_identity_with_real_git_objects(self):
        repo = self.root / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "user.name=Release fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args], cwd=repo, text=True,
            ).strip()

        git("init", "-q")
        git("commit", "--allow-empty", "-qm", "first")
        previous = git("rev-parse", "HEAD")
        git("commit", "--allow-empty", "-qm", "candidate")
        commit = git("rev-parse", "HEAD")
        for tag in ("v1.2.3", "v1.2.4"):
            git("tag", "-a", tag, "-m", tag)
        tag_object = git("rev-parse", "refs/tags/v1.2.3")
        other_tag = git("rev-parse", "refs/tags/v1.2.4")

        for tagged, label in ((True, "1.2.3"), (False, "snapshot-" + commit[:12])):
            dist = self.root / label
            dist.mkdir()
            stem = "open-libiec61850-" + label
            names = [stem + "-" + suffix for suffix in ASSET_SUFFIXES]
            if tagged:
                names.append("RELEASE_NOTES.md")
            for name in names:
                (dist / name).touch()
            fields = dict(commit=commit, ref="v" + label if tagged else "snapshot",
                          tag_object=tag_object if tagged else "")
            metadata = dist / (stem + "-build-metadata.json")

            def archive(revision):
                git("archive", "--format=tar.gz", "--prefix=" + stem + "/",
                    "--output=" + str(dist / (stem + "-source.tar.gz")), revision)

            def check(error=None, expected_tag=None, expected_commit=commit):
                digest = self.write_checksums(names, dist)
                args = [dist, label, "--tagged", str(tagged).lower(), "--expected-manifest-sha256", digest,
                        "--expected-commit", expected_commit]
                if expected_tag is not None or tagged:
                    args.extend(["--expected-tag-object", fields["tag_object"] if expected_tag is None else expected_tag])
                self.run_tool("check-release-assets.py", *args, error=error)

            archive(commit)
            metadata.write_text(json.dumps(fields), encoding="utf-8")
            check()
            if tagged:
                check("Expected full annotated tag object SHA", expected_tag="")
                check("Build metadata differs", expected_tag=other_tag)
            else:
                check("Snapshot label or tag object differs", expected_tag=tag_object)
                check("Snapshot label or tag object differs", expected_commit=previous)
            for field, replacement in (("commit", previous), ("ref", "other"), ("tag_object", other_tag)):
                metadata.write_text(json.dumps({**fields, field: replacement}), encoding="utf-8")
                check("Build metadata differs")
            metadata.write_text(json.dumps(fields), encoding="utf-8")
            archive(previous)
            check("Source archive differs")
