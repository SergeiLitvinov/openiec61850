"""Native group evidence requires ordered peer/server barriers and both final observations."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2] / "tests/interop/run-named-report-group-peer-test.py"
SPEC = importlib.util.spec_from_file_location("named_group_peer", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
NATIVE = "NATIVE GROUP PASS writes=3 rejected=1 captures=2/2 delivery=3/2 pressure=0 logs=2"


def through_barriers(recovery=False):
    state = MODULE.Acceptance(recovery)
    for mode in (MODULE.RECOVERY_MODES if recovery else MODULE.MODES):
        assert state.observe("client", "CLIENT MODE " + mode) == ("server", mode)
        assert state.observe("server", "SERVER MODE " + mode) == ("client", "\n")
    return state


class GroupPeerEvidence(unittest.TestCase):
    def test_complete_requires_both_roles_and_all_barriers(self):
        for order in [("client", "server"), ("server", "client")]:
            state = through_barriers()
            self.assertFalse(state.complete)
            for index, owner in enumerate(order):
                state.observe(owner, MODULE.CLIENT_PASS if owner == "client" else NATIVE)
                self.assertEqual(state.complete, index == 1)

    def test_missing_skipped_duplicate_or_wrong_role_barrier_refuses(self):
        for owner, line in [("server", "SERVER MODE m"), ("client", "CLIENT MODE a"),
                            ("server", "CLIENT MODE m"), ("client", "SERVER MODE m")]:
            with self.subTest(owner=owner, line=line), self.assertRaises(ValueError):
                MODULE.Acceptance().observe(owner, line)
        state = MODULE.Acceptance()
        state.observe("client", "CLIENT MODE m")
        for owner, line in [("client", "CLIENT MODE m"), ("server", "SERVER MODE a")]:
            with self.assertRaises(ValueError):
                state.observe(owner, line)
        state.observe("server", "SERVER MODE m")
        with self.assertRaises(ValueError):
            state.observe("server", "SERVER MODE m")

    def test_premature_or_fabricated_final_marker_refuses(self):
        for owner, line in [("client", MODULE.CLIENT_PASS), ("server", NATIVE)]:
            with self.assertRaises(ValueError):
                MODULE.Acceptance().observe(owner, line)
        for owner, line in [("server", MODULE.CLIENT_PASS), ("client", NATIVE),
                            ("client", MODULE.CLIENT_PASS.replace("stale=1", "stale=0")),
                            ("server", NATIVE.replace("captures=2/2", "captures=2/1")),
                            ("server", NATIVE.replace("pressure=0 logs=2", "pressure=-1")),
                            ("server", NATIVE + " extra")]:
            with self.subTest(owner=owner, line=line), self.assertRaises(ValueError):
                through_barriers().observe(owner, line)

    def test_duplicate_success_never_releases_a_second_barrier(self):
        state = through_barriers()
        state.observe("client", MODULE.CLIENT_PASS)
        with self.assertRaises(ValueError):
            state.observe("client", MODULE.CLIENT_PASS)
        state.observe("server", NATIVE)
        with self.assertRaises(ValueError):
            state.observe("server", NATIVE)
        with self.assertRaises(ValueError):
            state.observe("client", "CLIENT MODE m")

    def test_recovery_needs_both_positive_observations(self):
        state = through_barriers(True)
        state.observe("client", MODULE.RECOVERY_PASS)
        self.assertFalse(state.complete)
        state.observe("server", "NATIVE RECOVERY PASS captures=26/26 replay=26/26 pressure=2 generations=2 stale=1 atomic=1 offline=1 capture_fair=1 capture_atomic=1 logs=24")
        self.assertTrue(state.complete)

    def test_recovery_refuses_zero_pressure_wrong_generation_counts_and_missing_atomicity(self):
        native = "NATIVE RECOVERY PASS captures=26/26 replay=26/26 pressure=2 generations=2 stale=1 atomic=1 offline=1 capture_fair=1 capture_atomic=1 logs=24"
        for line in (native.replace("pressure=2", "pressure=0 logs=2"),
                     native.replace("generations=2", "generations=1"),
                     native.replace("replay=26/26", "replay=25/26"),
                     native.replace("atomic=1", "atomic=0"),
                     native.replace("offline=1", "offline=0"),
                     native.replace(" capture_fair=1", ""),
                     native.replace(" capture_atomic=1", ""), NATIVE):
            with self.subTest(line=line), self.assertRaises(ValueError):
                through_barriers(True).observe("server", line)
        with self.assertRaises(ValueError):
            through_barriers(True).observe("client", MODULE.CLIENT_PASS)

    def test_pressure_and_reconnect_barriers_cannot_be_skipped(self):
        state = MODULE.Acceptance(True)
        for mode in MODULE.RECOVERY_MODES[:6]:
            state.observe("client", "CLIENT MODE " + mode)
            state.observe("server", "SERVER MODE " + mode)
        self.assertEqual(state.observe("client", "CLIENT MODE q"), ("server", "q"))
        with self.assertRaises(ValueError):
            state.observe("client", "CLIENT MODE n")
        with self.assertRaises(ValueError):
            state.observe("server", "SERVER MODE n")
        state.observe("server", "SERVER MODE q")
        self.assertEqual(state.observe("client", "CLIENT MODE n"), ("server", "n"))


if __name__ == "__main__":
    unittest.main()
