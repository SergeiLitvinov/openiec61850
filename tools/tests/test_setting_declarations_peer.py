"""Do not mistake missing, duplicated or replayed peer profiles for acceptance."""
import importlib.util
from pathlib import Path
import sys
import unittest

DIRECTORY = Path(__file__).resolve().parents[2] / "tests/interop"
sys.path.insert(0, str(DIRECTORY))
SPEC = importlib.util.spec_from_file_location("setting_declarations_peer", DIRECTORY / "run-setting-declarations-peer-test.py")
PEER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PEER)


def evidence():
    return "".join(
        f"UPSTREAM SGCB DECLARATIONS PASS profile={profile} connections=3 checks=132\n"
        f"NATIVE SGCB DECLARATIONS PASS profile={profile} connections=3 publications=3 requests=79 activations=6\n"
        for profile in ("normal", "fragmented")) + "test result: ok. 1 passed; 0 failed; 0 ignored\n"


class Acceptance(unittest.TestCase):
    def test_live_graph_requires_reports_and_journal_from_both_participants(self):
        text = evidence().replace("publications=3", "publications=2")
        for profile in ("normal", "fragmented"):
            text += f"UPSTREAM SERVICE GRAPH PASS profile={profile} controls=1 reports=2 journal_queries=3\n"
            text += f"NATIVE SERVICE GRAPH PASS profile={profile} publications=2 controls=1 reports=2\n"
            for count in (1, 2):
                text += f"NATIVE JOURNAL CHECKPOINT RESTORED records={count}\n"
            for participant in ("UPSTREAM", "NATIVE"):
                text += f"{participant} LIVE GRAPH PASS profile={profile} urcb=2 records=2\n"
        PEER.require_acceptance(text, graph=True, live=True)
        for invalid in (text.replace("urcb=2", "urcb=1"), text.replace("records=2", "records=0"),
                        text.replace("NATIVE LIVE GRAPH PASS", "MISSING LIVE GRAPH PASS")):
            with self.subTest(text=invalid), self.assertRaises(RuntimeError):
                PEER.require_acceptance(invalid, graph=True, live=True)

    def test_complete_graph_requires_both_independent_participants(self):
        text = evidence().replace("publications=3", "publications=2")
        markers = "".join(
            f"UPSTREAM SERVICE GRAPH PASS profile={profile} controls=1 reports=2 journal_queries=3\n"
            f"NATIVE SERVICE GRAPH PASS profile={profile} publications=2 controls=1 reports=2\n"
            for profile in ("normal", "fragmented"))
        PEER.require_acceptance(text + markers, graph=True)
        for missing in (text, (text + markers).replace("reports=2", "reports=1"),
                        (text + markers).replace("controls=1", "controls=0")):
            with self.subTest(text=missing), self.assertRaises(RuntimeError):
                PEER.require_acceptance(missing, graph=True)

    def test_complete_profiles(self):
        PEER.require_acceptance(evidence())

    def test_missing_profile_or_unexecuted_test(self):
        for text in ("", evidence().replace("profile=fragmented", "profile=missing"),
                     evidence().replace("1 passed", "0 passed")):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                PEER.require_acceptance(text)

    def test_fragmentation_cannot_replay_requests_or_activation(self):
        for text in (evidence().replace("profile=fragmented connections=3 publications=3 requests=79", "profile=fragmented connections=3 publications=3 requests=80"),
                     evidence().replace("activations=6", "activations=7"),
                     evidence() + "UPSTREAM SGCB DECLARATIONS PASS profile=normal connections=3 checks=132\n"):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                PEER.require_acceptance(text)


if __name__ == "__main__":
    unittest.main()
