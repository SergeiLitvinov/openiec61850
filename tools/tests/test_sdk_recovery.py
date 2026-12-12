"""Offline withdrawal and recovery drills for the public preview downloader."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "sdk", Path(__file__).resolve().parents[2] / "tests/interop/run-published-sdk.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Recovery(unittest.TestCase):
    def test_recovery(self):
        files = {sdk.LINUX: b"linux", sdk.WINDOWS: b"windows"}
        files[sdk.SUMS] = "".join(f"{digest(v)}  {k}\n" for k, v in files.items()).encode()
        pins = {k: (i, digest(v)) for i, (k, v) in enumerate(files.items())}
        assets = [dict(name=k, id=i, digest="sha256:" + h, state="uploaded")
                  for k, (i, h) in pins.items()]
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            for name, data in files.items():
                entry = tarfile.TarInfo("sdk/" + name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        layer = buf.getvalue()
        config = json.dumps({"config": {"Labels": {
            "org.opencontainers.image.revision": sdk.SOURCE,
            "org.opencontainers.image.source": "https://github.com/" + sdk.REPO}}}).encode()

        def descriptor(data):
            return dict(digest="sha256:" + digest(data), size=len(data))

        manifest = json.dumps(dict(config=descriptor(config), layers=[descriptor(layer)])).encode()

        for case in ("withdrawn", "replaced", "corrupt", "ok"):
            checks = 0

            def fetch(url, path, headers=""):
                nonlocal checks
                if "/git/ref/" in url:
                    data = dict(object=dict(type="commit", sha=sdk.SOURCE))
                elif "/actions/" in url:
                    data = dict(head_sha=sdk.WORKFLOW, conclusion="success",
                                path=".github/workflows/sdk.yml")
                elif "/releases/tags/" in url:
                    checks += 1
                    data = dict(id=sdk.RELEASE, assets=assets,
                                draft=checks == 2 and case == "withdrawn")
                    if checks == 2 and case == "replaced":
                        data["assets"] = [dict(assets[0], id=99), *assets[1:]]
                elif "/token?" in url:
                    data = dict(token="test")
                elif "/manifests/" in url:
                    data = manifest
                elif url.endswith(digest(config)):
                    data = config
                elif url.endswith(digest(layer)):
                    data = layer[:-1] if case == "corrupt" else layer
                else:
                    self.fail(url)
                path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
                return path

            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp, patch.multiple(
                    sdk, FILES=pins, MANIFEST=digest(manifest), fetch=fetch):
                dest = Path(tmp) / "sdk"
                if case == "ok":
                    sdk.save(dest, True)
                    with self.assertRaises(ValueError):
                        sdk.save(dest, True)
                    self.assertEqual({p.name: p.read_bytes() for p in dest.iterdir()}, files)
                else:
                    with self.assertRaises(ValueError):
                        sdk.save(dest, True)
                    self.assertEqual(list(Path(tmp).iterdir()), [])
                self.assertEqual(checks, 1 if case == "corrupt" else 2)
