"""Phase barriers must reject stale, skipped, duplicate or premature acceptance markers."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2] / "tests/interop/run-model-publication-peer-test.py"
SPEC = importlib.util.spec_from_file_location("model_publication_peer", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class PublicationPeerEvidence(unittest.TestCase):
    def test_every_commit_precedes_next_peer_phase(self):
        state = MODULE.Acceptance()
        for phase in range(1, 5):
            observation = f"CLIENT PHASE {phase} PASS domains={2 if phase == 4 else 1} variables={2 if phase <= 2 else 1}"
            action = state.observe("client", observation)
            self.assertEqual(action, ("server", str(phase + 1) if phase < 4 else "x"))
            if phase < 4:
                generation = phase + 1
                self.assertEqual(state.observe("server", f"SERVER PUBLISHED generation={generation} rows={2 if generation in (2, 4) else 1} dataset_generation=1"), ("client", "\n"))
        self.assertFalse(state.complete)
        self.assertEqual(state.observe("server", "NATIVE PUBLICATION PASS connections=1 publications=3 requests=25"), ("client", "\n"))
        state.observe("client", "UPSTREAM PUBLICATION PASS connections=1 phases=4")
        self.assertTrue(state.complete)

    def test_missing_stale_or_wrong_role_evidence_refuses(self):
        for owner, line in (("client", "UPSTREAM PUBLICATION PASS connections=1 phases=4"),
                            ("server", "NATIVE PUBLICATION PASS connections=1 publications=3 requests=25"),
                            ("client", "CLIENT PHASE 2 PASS domains=1 variables=2"),
                            ("client", "CLIENT PHASE 1 PASS domains=2 variables=1"),
                            ("server", "SERVER PUBLISHED generation=2 rows=2 dataset_generation=1"),
                            ("server", "CLIENT PHASE 1 PASS domains=1 variables=1"),
                            ("client", "SERVER PUBLISHED generation=2 rows=2 dataset_generation=1"),
                            ("server", "garbage")):
            with self.assertRaises(RuntimeError):
                MODULE.Acceptance().observe(owner, line)
        for line in ("SERVER PUBLISHED generation=3 rows=1 dataset_generation=1",
                     "SERVER PUBLISHED generation=2 rows=2 dataset_generation=2"):
            state = MODULE.Acceptance()
            state.observe("client", "CLIENT PHASE 1 PASS domains=1 variables=2")
            with self.assertRaises(RuntimeError):
                state.observe("server", line)


if __name__ == "__main__":
    unittest.main()
