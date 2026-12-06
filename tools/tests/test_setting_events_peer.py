"""Require both independently executed transports and exact physical/event/history counts."""
import importlib.util
from pathlib import Path
import sys
import unittest

DIRECTORY = Path(__file__).resolve().parents[2] / "tests/interop"
sys.path.insert(0, str(DIRECTORY))
SPEC = importlib.util.spec_from_file_location("setting_events_peer", DIRECTORY / "run-setting-events-peer-test.py")
PEER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PEER)


def evidence():
    return "".join(
        f"UPSTREAM SETTING EVENTS PASS profile={profile} connections=2 checks=185 reports=4 records=6\n"
        f"NATIVE SETTING EVENTS PASS profile={profile} connections=2 requests=34 activations=3 reports=4 records=6\n"
        for profile in ("normal", "fragmented")) + "test result: ok. 1 passed; 0 failed; 0 ignored\n"


class Acceptance(unittest.TestCase):
    def test_reengineering_requires_both_capture_epochs(self):
        text = "".join(
            f"JOURNAL PAIR PENDING profile={profile}\n"
            f"UPSTREAM SETTING HISTORY PASS profile={profile} connections=2 checks=244 reports=6 records=8 replayed=3\n"
            f"NATIVE REENGINEERED SETTING HISTORY PASS profile={profile} connections=2 requests=46 activations=4 reports=6 records=8 captured=4 replayed=3 qualified=4 epochs=2\n"
            for profile in ("normal", "fragmented")) + "test result: ok. 1 passed; 0 failed\n"
        PEER.require_acceptance(text, reengineer=True)
        for before, after in (("epochs=2", "epochs=1"), ("qualified=4", "qualified=0"),
                              ("replayed=3", "replayed=2"), ("fragmented", "missing"),
                              ("checks=244", "checks=242"), ("requests=46", "requests=44"),
                              ("JOURNAL PAIR PENDING", "MISSING")):
            with self.subTest(before=before), self.assertRaises(RuntimeError):
                PEER.require_acceptance(text.replace(before, after), reengineer=True)

    def test_qualified_history_requires_actual_native_proof_for_every_record(self):
        text = "".join(
            f"JOURNAL PAIR PENDING profile={profile}\n"
            f"UPSTREAM SETTING HISTORY PASS profile={profile} connections=2 checks=210 reports=6 records=8 replayed=3\n"
            f"NATIVE NAMED SETTING HISTORY PASS profile={profile} connections=2 requests=36 activations=4 reports=6 records=8 captured=4 replayed=3 qualified=4 model_namespace=7001\n"
            for profile in ("normal", "fragmented")) + "test result: ok. 1 passed; 0 failed\n"
        PEER.require_acceptance(text, qualified=True)
        for before, after in (("qualified=4", "qualified=0"), ("model_namespace=7001", "model_namespace=0"),
                              ("NATIVE NAMED SETTING HISTORY", "NATIVE SETTING HISTORY"),
                              ("fragmented connections=2 requests=36", "fragmented connections=2 requests=37")):
            with self.subTest(before=before), self.assertRaises(RuntimeError):
                PEER.require_acceptance(text.replace(before, after), qualified=True)
        with self.assertRaises(RuntimeError):
            PEER.require_acceptance(evidence(), qualified=True)

    def test_history_requires_preserved_records_and_complete_resume(self):
        text = "".join(
            f"JOURNAL PAIR PENDING profile={profile}\n"
            f"UPSTREAM SETTING HISTORY PASS profile={profile} connections=2 checks=210 reports=6 records=8 replayed=3\n"
            f"NATIVE SETTING HISTORY PASS profile={profile} connections=2 requests=36 activations=4 reports=6 records=8 captured=4 replayed=3\n"
            for profile in ("normal", "fragmented")) + "test result: ok. 1 passed; 0 failed\n"
        PEER.require_acceptance(text, history=True)
        for before, after in (("replayed=3", "replayed=2"), ("captured=4", "captured=0"),
                              ("records=8", "records=6"), ("activations=4", "activations=5"),
                              ("fragmented connections=2 requests=36", "fragmented connections=2 requests=37")):
            with self.subTest(before=before), self.assertRaises(RuntimeError):
                PEER.require_acceptance(text.replace(before, after), history=True)
        with self.assertRaises(RuntimeError):
            PEER.require_acceptance(evidence(), history=True)

    def test_complete_profiles(self):
        PEER.require_acceptance(evidence())

    def test_requires_both_participants_and_transports(self):
        for name in ("UPSTREAM", "NATIVE", "fragmented", "normal"):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                PEER.require_acceptance(evidence().replace(name, "MISSING"))

    def test_no_missing_reports_records_or_extra_activation(self):
        for before, after in (("reports=4", "reports=0"), ("records=6", "records=4"),
                              ("activations=3", "activations=4"), ("connections=2", "connections=1")):
            with self.subTest(before=before), self.assertRaises(RuntimeError):
                PEER.require_acceptance(evidence().replace(before, after))

    def test_no_replayed_fragmented_dispatch_or_duplicate_results(self):
        for text in (evidence().replace("fragmented connections=2 requests=34", "fragmented connections=2 requests=35"),
                     evidence() + evidence()):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                PEER.require_acceptance(text)

    def test_test_must_execute(self):
        with self.assertRaises(RuntimeError):
            PEER.require_acceptance(evidence().replace("1 passed", "0 passed"))


if __name__ == "__main__":
    unittest.main()
