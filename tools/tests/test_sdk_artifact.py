"""Actions artifact identity tests with synthetic metadata."""
import json
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import sdk_artifact as sdk


def fixture(root, platform, commit, payload=b"archive"):
    folder = root / ("sdk-" + platform)
    (folder / "audit").mkdir(parents=True)
    target, suffix = sdk.PLATFORMS[platform]
    name = f"open-libiec61850-{commit[:12]}-{suffix}"
    archive = folder / ("1-" + name)
    bundle = name.removesuffix(".zip").removesuffix(".tar.gz")
    member = bundle + "/include/api.h"
    if platform == "Windows":
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr(member, payload)
    else:
        with tarfile.open(archive, "w:gz") as tar:
            item = tarfile.TarInfo(member)
            item.size = len(payload)
            tar.addfile(item, io.BytesIO(payload))
    manifest = {"include/api.h": hashlib.sha256(payload).hexdigest()}
    sha = sdk.digest(archive)
    identity = dict(commit=commit, target=target)
    component = dict(name=name, hashes=[dict(alg="SHA-256", content=sha)])
    for path, data in {
        "comparison.json": dict(identity, archive_sha256=[sha, sha], files=[manifest, manifest]),
        "audit/inventory.json": identity,
        "audit/sdk.cdx.json": dict(metadata=dict(component=component)),
    }.items():
        (folder / path).write_text(json.dumps(data))
    (folder / "audit/rust-attributions.txt").write_text("test fixture")
    return folder


class Artifact(unittest.TestCase):
    def test_candidate_review(self):
        commit = "b" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for platform in sdk.PLATFORMS:
                fixture(root, platform, commit)
            def pins():
                return {p: sdk.inspect(root / ("sdk-" + p), p, commit, True)[2]
                        for p in sdk.PLATFORMS}
            contract = {"include/api.h": hashlib.sha256(b"archive").hexdigest()}
            with patch.object(sdk, "source_contract", return_value=(contract, {"guide": "pinned"})):
                a = sdk.verify(root, commit, pins(), "owner/test")
                self.assertEqual(a["status"], "unsigned-candidate")
                self.assertEqual(a["packaged_source_files"], contract)
                self.assertEqual(a["review_sources"], {"guide": "pinned"})
                self.assertEqual(set(a["platforms"]), set(sdk.PLATFORMS))
                sdk.shutil.rmtree(root / "sdk-Windows")
                fixture(root, "Windows", commit, b"different")
                with self.assertRaisesRegex(ValueError, "Windows SDK differs from source"):
                    sdk.verify(root, commit, pins(), "owner/test")

    def test_inner_manifests(self):
        commit = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            for platform in sdk.PLATFORMS:
                folder = fixture(Path(tmp), platform, commit)
                archive, = folder.glob("1-*")
                bundle = archive.name[2:].removesuffix(".zip").removesuffix(".tar.gz")
                good = json.loads((folder / "comparison.json").read_text())["files"][0]
                wrong = {"include/api.h": "0" * 64}
                for pair in ([good], [good, wrong], [wrong, wrong], [{}, {}]):
                    with self.assertRaises(ValueError):
                        sdk.check_contents(archive, bundle, pair)
                for name in ("../escape", "/absolute", "x\\y", "NUL.txt", "a:b",
                             "Include/api.h", "include", "missing"):
                    bad = {**good, name: "0" * 64}
                    with self.assertRaises(ValueError):
                        sdk.check_contents(archive, bundle, [bad, bad])
                with patch.object(sdk, "MAX_PAYLOAD", 1), self.assertRaises(ValueError):
                    sdk.check_contents(archive, bundle, [good, good])
                if platform == "Windows":
                    with zipfile.ZipFile(archive, "a") as z, self.assertWarns(UserWarning):
                        z.writestr(bundle + "/include/api.h", b"archive")
                else:
                    with tarfile.open(archive, "w:gz") as tar:
                        item = tarfile.TarInfo(bundle + "/include/api.h")
                        item.type = tarfile.SYMTYPE
                        item.linkname = "../../outside"
                        tar.addfile(item)
                with self.assertRaises(ValueError):
                    sdk.check_contents(archive, bundle, [good, good])

    def test_download(self):
        commit = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pins = {}
            for platform in sdk.PLATFORMS:
                folder = fixture(root, platform, commit)
                with patch.object(sdk.subprocess, "run") as run:
                    pins[platform] = sdk.accept(folder, platform, commit)
                    run.assert_called_once()
            sdk.verify(root, commit, pins)
            for file in list(folder.rglob("*")):
                if file.is_file():
                    data = file.read_bytes()
                    with self.subTest(file=file.name):
                        file.unlink()
                        with self.assertRaises(ValueError):
                            sdk.verify(root, commit, pins)
                        file.write_bytes(data + b" ")
                        with self.assertRaises(ValueError):
                            sdk.verify(root, commit, pins)
                        file.write_bytes(data)
            with self.assertRaises(ValueError):
                sdk.verify(root, commit[:-1] + "b", pins)
            (folder / "extra").touch()
            with self.assertRaises(ValueError):
                sdk.verify(root, commit, pins)

    def test_replacement_during_acceptance(self):
        commit = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            folder = fixture(Path(tmp), "Linux", commit)

            def replace(*args, **kwargs):
                (folder / "audit/rust-attributions.txt").write_text("changed")

            with patch.object(sdk.subprocess, "run", side_effect=replace):
                with self.assertRaisesRegex(ValueError, "during acceptance"):
                    sdk.accept(folder, "Linux", commit)
