import json
import os
import shutil
import runpy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import macos_sdk as sdk
from tools import macho_sdk


class AppleCandidate(unittest.TestCase):
    def test_artifact_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, downloaded, prefix = (root / n for n in ("candidate", "download", "prefix"))
            prefix.mkdir()
            (prefix / sdk.DYLIB).write_bytes(b"fixture")
            (source / "audit").mkdir(parents=True)
            for name in ("inventory.json", "sdk.cdx.json", "rust-attributions.txt"):
                (source / "audit" / name).write_bytes(b"original")
            revision = "a" * 40
            bundle = f"open-libiec61850-{revision[:12]}-macos-arm64"
            archive = source / (bundle + ".tar.gz")
            files = sdk.pack(prefix, archive, bundle)
            report = dict(commit=revision, target="aarch64-apple-darwin",
                          deployment_target=sdk.DEPLOYMENT, files=[files, files],
                          archive_sha256=[sdk.digest(archive)] * 2)
            (source / "comparison.json").write_text(json.dumps(report), encoding="utf-8")
            shutil.copytree(source, downloaded)
            sdk.verify_download(source, downloaded, revision)
            with self.assertRaisesRegex(ValueError, "identity"):
                sdk.verify_download(source, downloaded, revision[:-1] + "b")
            for name in (archive.name, "audit/sdk.cdx.json", "comparison.json", "extra"):
                with self.subTest(name=name):
                    path = downloaded / name
                    path.write_bytes(b"changed")
                    with self.assertRaises(ValueError):
                        sdk.verify_download(source, downloaded, revision)
                    path.unlink()
                    if (source / name).is_file():
                        with self.assertRaises(ValueError):
                            sdk.verify_download(source, downloaded, revision)
                        shutil.copyfile(source / name, path)

    def test_native_inventory(self):
        inspect = runpy.run_path(str(sdk.ROOT / "tools/audit-native-sdk.py"))["inspect_native"]
        identity = "@rpath/" + sdk.DYLIB
        base = ["arm64"] * 3 + ["file:\n" + identity,
                                f"file:\n{identity} (version)\n/usr/lib/libSystem.B.dylib (version)"]
        for members, symbols, valid in (
            ("example.hash.rcgu.o", "_malloc", True),
            ("libsqlite3_sys.hash.rcgu.o\nsqlite3.o", "_malloc", True),
            ("sqlite3.o", "", False),
            ("example.hash.rcgu.o", "_pcap_open_live", False),
        ):
            with patch.dict(os.environ, OPENIEC61850_MACHO_NM="/rust/bin/llvm-nm"), \
                    patch("subprocess.check_output", side_effect=base + [members, symbols]) as commands, \
                    patch.object(Path, "read_text", return_value=""):
                if valid:
                    self.assertEqual(inspect(Path("."), "aarch64-apple-darwin")[2],
                                     ["/usr/lib/libSystem.B.dylib"])
                    self.assertEqual(commands.call_args.args[0][:2], ["/rust/bin/llvm-nm", "-u"])
                else:
                    with self.assertRaises(ValueError):
                        inspect(Path("."), "aarch64-apple-darwin")

    def test_deployment(self):
        command = "Load command 0\n cmd LC_BUILD_VERSION\n platform 1\n minos 15.0\n sdk 26.1\n"
        for valid in (command, command.replace("platform 1", "platform MACOS")):
            with patch.object(macho_sdk, "output", return_value=valid):
                macho_sdk.deployment("test")
        for invalid in ("", command * 2, command.replace("15.0", "15.1"),
                        command.replace("platform 1", "platform 2"),
                        command.replace("minos", "sdk")):
            with patch.object(macho_sdk, "output", return_value=invalid), self.assertRaises(ValueError):
                macho_sdk.deployment("test")

    def test_reproduction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"
            prefix.mkdir()
            payload = prefix / sdk.DYLIB
            payload.write_bytes(b"fixture")
            a, b, c = (root / (n + ".tar.gz") for n in "abc")
            first = sdk.pack(prefix, a, "kit")
            os.utime(payload, (1234567890, 1234567890))
            second = sdk.pack(prefix, b, "kit")
            sdk.compare(a, b, "kit", [first, second])
            payload.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "archives differ"):
                sdk.compare(a, c, "kit", [first, sdk.pack(prefix, c, "kit")])

    def test_macho_policy(self):
        identity = "@rpath/" + sdk.DYLIB
        system = "/usr/lib/libSystem.B.dylib"
        good = ["arm64"] * 3 + ["file:\n" + identity,
                                f"file:\n\t{identity} (version)\n\t{system} (version)"]
        with patch.object(macho_sdk, "output", side_effect=good):
            self.assertEqual(sdk.dependencies(Path(".")), [system])
        for i, bad in enumerate(["x86_64", "arm64 x86_64", "", "file:\n/tmp/lib",
                                 good[-1].replace(system, "/opt/homebrew/lib/libfoo.dylib")]):
            replies = good.copy()
            replies[i] = bad
            with patch.object(macho_sdk, "output", side_effect=replies), self.assertRaises(ValueError):
                sdk.dependencies(Path("."))
