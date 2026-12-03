"""A workload is accepted only after independent evidence covers every planned case."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

DIRECTORY = Path(__file__).resolve().parents[2] / "tests/interop"
sys.path.insert(0, str(DIRECTORY))
import owned_report_results as results


def matrix():
    lines = []
    for h in results.SIZES:
        for p in results.SIZES:
            client = dict.fromkeys(results.CLIENT_FIELDS, 1)
            client.update(history=h, pending=p, initial=h+p, resumed=4, gi=1, release=3)
            host = dict.fromkeys(results.HOST_FIELDS, 1)
            host.update(history=h, pending=p, repeat=0, debug=1, frames=h+p+5, retained=min(h+p+1,16384))
            lines.extend(["test peer ... UPSTREAM_OWNED_LOAD_RESULT " + " ".join(f"{k}={v}" for k,v in sorted(client.items())),
                          "OWNED_LOAD_RESULT " + " ".join(f"{k}={v}" for k,v in sorted(host.items()))])
    return "\n".join(lines)


class OwnedReportResults(unittest.TestCase):
    def test_loss_proof_distinguishes_old_local_admission_from_replacement_delivery(self):
        lines = []
        for fresh,h,p in [(0,16384,1024),(1,1024,16384)]:
            client = dict.fromkeys(results.CLIENT_FIELDS,1)
            client.update(history=h,pending=p,initial=h+p+1,resumed=4,gi=1,release=3)
            lines.append("UPSTREAM_OWNED_LOAD_RESULT "+" ".join(f"{k}={v}" for k,v in client.items()))
            lines.append(f"OWNED LOSS PASS fresh={fresh} previous_admitted=100 frames=17514 slots_released=1 pending_cleared=1 replay_all=1")
        output = "\n".join(lines)
        self.assertEqual(len(results.loss_observations(output)),2)
        for bad in (output.replace("frames=17514","frames=17414"),output.replace("pending_cleared=1","pending_cleared=0"),"\n".join(lines[:2])):
            with self.assertRaises(ValueError): results.loss_observations(bad)

    def test_pressure_requires_both_modes_observed_denial_and_complete_independent_drain(self):
        lines = []
        for fresh,h,p in [(0,16384,1024),(1,1024,16384)]:
            client = dict.fromkeys(results.CLIENT_FIELDS,1)
            client.update(history=h,pending=p,initial=h+p+1,resumed=4,gi=1,release=3)
            lines.append("UPSTREAM_OWNED_LOAD_RESULT "+" ".join(f"{k}={v}" for k,v in client.items()))
            lines.append(f"OWNED PRESSURE PASS fresh={fresh} blocked=1 partial=1 appended=1 preserved=32 reads_held=1 cancellation=1 deadline=1 frames={h+p+6}")
        output = "\n".join(lines)
        self.assertEqual(len(results.pressure_observations(output)),2)
        for bad in (output.replace("blocked=1","blocked=0"),output.replace("frames=17414","frames=17413"),"\n".join(lines[:2]),output+"\n"+"\n".join(lines[-2:])):
            with self.assertRaises(ValueError): results.pressure_observations(bad)

    def test_complete_matrix_keeps_all_observations_and_explicit_observed_statistics(self):
        rows = results.observations(matrix(), 1, False)
        self.assertEqual(len(rows),9)
        groups = results.summary(rows)
        self.assertEqual(len(groups),9)
        self.assertTrue(all(g["observations"] == 1 for g in groups))
        self.assertEqual(groups[-1]["client_initial_us"], {"min":1, "median":1, "max":1})

    def test_missing_duplicate_or_unmatched_observations_never_pass(self):
        data = matrix()
        for bad in ("\n".join(data.splitlines()[:-2]), data+"\n"+"\n".join(data.splitlines()[-2:]), data.splitlines()[0], data.replace("frames=21", "frames=20")):
            with self.subTest(case=bad[-70:]), self.assertRaises(ValueError):
                results.observations(bad,1,False)

    def test_wrong_mode_identity_or_non_integer_fields_never_pass(self):
        for bad in (matrix().replace("debug=1","debug=0"), matrix().replace("initial=16", "initial=17"), matrix().replace("initial_us=1", "initial_us=nan"), matrix().replace("cancel_calls=1", "cancel_calls=0")):
            with self.assertRaises(ValueError):
                results.observations(bad,1,False)

    def test_interrupted_publication_leaves_valid_incomplete_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "debug.json"
            results.publish(path, {"complete":False})
            with patch.object(results.json,"dump",side_effect=OSError("interrupted")), self.assertRaises(OSError):
                results.publish(path, {"complete":True})
            self.assertEqual(json.loads(path.read_text()), {"complete":False})
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_environment_denial_replaces_old_success_before_starting_any_build(self):
        spec = importlib.util.spec_from_file_location("owned_peer", DIRECTORY / "run-owned-report-peer-test.py")
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            suffix = "" if sys.platform == "win32" else "-linux"
            path = root / f"target/owned-report-load{suffix}/debug.json"
            path.parent.mkdir(parents=True); results.publish(path, {"complete":True})
            with patch.object(module,"ROOT",root), patch.object(sys,"argv",["owned","--load"]), \
                    patch.object(module,"require_loopback_tcp",side_effect=RuntimeError("denied")), \
                    patch.object(module,"run") as execute, self.assertRaises(RuntimeError):
                module.main()
            execute.assert_not_called()
            status = json.loads(path.read_text())
            self.assertFalse(status["complete"])
            self.assertEqual(status["planned"],27)


if __name__ == "__main__":
    unittest.main()
