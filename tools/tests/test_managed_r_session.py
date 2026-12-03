"""The managed interoperability oracle never promotes a peer limitation to support."""
from pathlib import Path
import importlib.util
import io
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/interop"))
from managed_r_session import accept_peer

class ManagedRSessionOracle(unittest.TestCase):
    def test_complete_positive_roles_and_profiles(self):
        for direction, opposite in (("send", "receive"), ("receive", "send")):
            for protocol in ("goose", "sv"):
                for profile in (0, 2, 3, 4, 5, 11):
                    if direction == "send" and profile == 11: continue
                    with self.subTest(direction=direction, protocol=protocol, profile=profile):
                        self.assertEqual(accept_peer(direction, protocol, profile, 0,
                            f"READY\nRSESSION {opposite} {protocol} {profile} PASS\n", ""), "PASS")
    def test_known_refusal_requires_exact_role_profile_status_and_zero_delivery(self):
        for protocol in ("goose", "sv"):
            self.assertEqual(accept_peer("send", protocol, 11, 1, "READY\n",
                                        "RSESSION received=0 invalid=0\n"), "KNOWN-REFUSAL")
        for direction, profile, code, output, errors in (
                ("receive", 11, 1, "", "RSESSION received=0 invalid=0"),
                ("send", 4, 1, "", "RSESSION received=0 invalid=0"),
                ("send", 11, 0, "RSESSION receive goose 11 PASS", ""),
                ("send", 11, 2, "", "RSESSION received=0 invalid=0"),
                ("send", 11, 1, "", "RSESSION received=1 invalid=0"),
                ("send", 11, 1, "", "RSESSION received=0 invalid=1"),
                ("send", 11, 1, "", "unrelated failure")):
            with self.subTest(direction=direction, profile=profile, code=code, errors=errors):
                with self.assertRaises(RuntimeError): accept_peer(direction, "goose", profile, code, output, errors)
    def test_missing_wrong_or_failed_positive_markers_are_not_acceptance(self):
        for code, output, errors in ((0, "", ""), (1, "RSESSION send sv 4 PASS", ""),
                (0, "RSESSION send goose 4 PASS", ""), (0, "RSESSION send sv 5 PASS", ""),
                (0, "RSESSION send sv 4 PASS", "unexpected diagnostic"),
                (0, "RSESSION send sv 4 PASS\nincomplete tail", "")):
            with self.subTest(code=code, output=output, errors=errors):
                with self.assertRaises(RuntimeError): accept_peer("receive", "sv", 4, code, output, errors)

    def test_incompatible_modes_refuse_before_any_build_or_peer_start(self):
        path = Path(__file__).resolve().parents[2] / "tests/interop/run-r-session-peer-test.py"
        spec = importlib.util.spec_from_file_location("r_session_harness", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for extra in ("--trace", "--build-only"):
            with self.subTest(extra=extra), patch.object(sys, "argv", [str(path), "--managed", extra]), \
                    patch.object(module, "run") as execute, patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as caught: module.main()
                self.assertEqual(caught.exception.code, 2)
                execute.assert_not_called()

if __name__ == "__main__": unittest.main()
