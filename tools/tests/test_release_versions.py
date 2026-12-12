from pathlib import Path
import unittest
from unittest.mock import patch

from tools import check_release_versions as guard


class ReleaseVersions(unittest.TestCase):
    def test_workspace(self):
        root = Path(__file__).resolve().parents[2]
        entries = dict(guard.versions(root))
        self.assertTrue({"Python", ".NET", "drivers/CMakeLists.txt", "Cargo.lock openiec61850-ffi"} <= entries.keys())
        guard.check(root, "v" + entries["crates/openiec61850-ffi"])

    def test_missing_and_stale_versions(self):
        with patch.object(guard, "versions", return_value=[("Python", None), ("CMake", "0.0.1")]):
            with self.assertRaisesRegex(ValueError, "Python.*CMake"):
                guard.check(None, "v0.0.2")
            with self.assertRaises(ValueError):
                guard.check(None, "0.0.2")

    def test_platform_pins_and_aliases(self):
        manifest = {
            "dependencies": {"core": "0.0.2", "unrelated": "1"},
            "target": {"cfg(windows)": {"build-dependencies": {
                "other": {"package": "core", "version": "=0.0.1"},
            }}},
            "dev-dependencies": {"core": "=0.0.2"},
        }
        self.assertEqual(dict(guard.dependency_versions("pkg", manifest, {"core"})), {
            "pkg dependencies core": None,
            "pkg dev-dependencies core": "0.0.2",
            "pkg target.cfg(windows) build-dependencies other": "0.0.1",
        })
