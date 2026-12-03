"""Environment failure must not become a protocol failure or a passing profile."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

DIRECTORY = Path(__file__).resolve().parents[2] / "tests/interop"
sys.path.insert(0, str(DIRECTORY))
from peer_environment import PeerEnvironmentError, require_loopback_tcp


def supervisor(name):
    spec = importlib.util.spec_from_file_location(name, DIRECTORY / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PeerEnvironment(unittest.TestCase):
    def test_completed_failed_matrix_never_claims_acceptance(self):
        module = supervisor("run-full-peer-test")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            module.write_summary(path, 3, [{"exit": 0}, {"exit": 1}, {"exit": -1}])
            result = json.loads(path.read_text())
            self.assertTrue(result["complete"])
            self.assertFalse(result["all_passed"])
            self.assertEqual((result["executed"], result["passed"], result["failed"]), (3, 1, 2))
            module.write_summary(path, 3, [{"exit": 0}])
            result = json.loads(path.read_text())
            self.assertFalse(result["complete"])
            self.assertFalse(result["all_passed"])
            module.write_summary(path, 1, [{"exit": 0}])
            self.assertTrue(json.loads(path.read_text())["all_passed"])
            module.write_summary(path, 0, [])
            self.assertFalse(json.loads(path.read_text())["all_passed"])

    def test_interrupted_summary_preserves_previous_valid_observation(self):
        module = supervisor("run-full-peer-test")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            module.write_summary(path, 2, [{"exit": 0}])
            previous = path.read_bytes()
            with patch.object(module.json, "dump", side_effect=OSError("interrupted write")):
                with self.assertRaises(OSError):
                    module.write_summary(path, 2, [{"exit": 0}, {"exit": 0}])
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(list(Path(directory).iterdir()), [path])
            with patch.object(module.Path, "replace", side_effect=PermissionError("reader lock")):
                with self.assertRaises(PermissionError):
                    module.write_summary(path, 2, [{"exit": 0}, {"exit": 0}])
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(list(Path(directory).iterdir()), [path])

    @unittest.skipUnless(os.name == "nt", "complete peer supervisor requires Windows GNU")
    def test_known_named_failure_keeps_nonzero_exit_and_matrix_failure(self):
        module = supervisor("run-full-peer-test")
        from types import SimpleNamespace
        selected = [("build-peer", ["build"]), ("reverse-conclude", ["strict"]),
                    ("owned-normal", ["owned"])]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(module, "ROOT", root), patch.object(module, "jobs", return_value=selected), \
                    patch.object(sys, "argv", ["full"]), patch("builtins.print"), \
                    patch.object(module, "require_loopback_tcp"), \
                    patch.object(module.subprocess, "run", side_effect=[
                        SimpleNamespace(returncode=0), SimpleNamespace(returncode=0),
                        SimpleNamespace(returncode=1),
                        SimpleNamespace(returncode=0)]) as run:
                with self.assertRaises(SystemExit) as stopped:
                    module.main()
            self.assertEqual(stopped.exception.code, 1)
            self.assertEqual(run.call_count, 4)
            result = json.loads((root / "target/full-peer/summary.json").read_text())
            self.assertTrue(result["complete"])
            self.assertFalse(result["all_passed"])
            self.assertEqual((result["passed"], result["failed"]), (2, 1))
            self.assertEqual(result["results"][1]["exit"], 1)

    def test_real_bidirectional_loopback(self):
        require_loopback_tcp()

    def test_connect_denial_is_distinct_from_protocol_results(self):
        denied = PermissionError(10013, "local socket access denied")
        with patch("peer_environment.socket.create_connection", side_effect=denied) as connect:
            with self.assertRaisesRegex(PeerEnvironmentError, r"connect \(OS 10013\)") as result:
                require_loopback_tcp()
        self.assertIs(result.exception.__cause__, denied)
        self.assertEqual(connect.call_count, 1)
        self.assertIn("Protocol profiles were not started", str(result.exception))

    def test_selected_denial_retains_empty_incomplete_manifest_and_skips_build(self):
        module = supervisor("run-selected-peer-test")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(module, "ROOT", root), patch.object(sys, "argv", ["selected"]), \
                    patch.object(module, "require_loopback_tcp", side_effect=PeerEnvironmentError("blocked")), \
                    patch.object(module, "execute") as execute:
                with self.assertRaises(PeerEnvironmentError):
                    module.main()
            manifest = json.loads((root / "target/interop/selected-summary.json").read_text())
            self.assertFalse(manifest["complete"])
            self.assertEqual(manifest["profiles"], [])
            self.assertEqual(manifest["planned"], 38)
            self.assertEqual(manifest["environment_error"], "blocked")
            execute.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "complete peer supervisor requires Windows GNU")
    def test_full_denial_runs_no_peer_process_or_build(self):
        module = supervisor("run-full-peer-test")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(module, "ROOT", root), patch.object(sys, "argv", ["full"]), \
                    patch.object(module, "require_loopback_tcp", side_effect=PeerEnvironmentError("blocked")), \
                    patch.object(module.subprocess, "run") as run:
                with self.assertRaises(PeerEnvironmentError):
                    module.main()
            manifest = json.loads((root / "target/full-peer/summary.json").read_text())
            self.assertFalse(manifest["complete"])
            self.assertEqual(manifest["results"], [])
            self.assertEqual(manifest["planned"], len(module.jobs()))
            self.assertEqual(manifest["environment_error"], "blocked")
            run.assert_not_called()

    def test_list_needs_no_transport_permission(self):
        module = supervisor("run-full-peer-test")
        with patch.object(sys, "argv", ["full", "--list"]), \
                patch.object(module, "require_loopback_tcp") as prerequisite, \
                patch("builtins.print") as output:
            module.main()
        prerequisite.assert_not_called()
        self.assertEqual(output.call_count, len(module.jobs()))


if __name__ == "__main__":
    unittest.main()
