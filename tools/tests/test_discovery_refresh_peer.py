"""Independent harness evidence must include every complete refreshed observation."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2] / "tests/interop/run-discovery-refresh-peer-test.py"
SPEC = importlib.util.spec_from_file_location("discovery_refresh_peer", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DiscoveryRefreshEvidence(unittest.TestCase):
    def test_fault_evidence_requires_all_refusals_and_independent_recovery(self):
        rows = [f"FAULT REFUSED generation={generation} pages={pages} attributes={attributes}"
                for generation, pages, attributes in ((1, 0, 0), (2, 1, 0), (3, 2, 0), (4, 0, 0), (5, 3, 0), (6, 4, 1), (7, 0, 0))]
        output = "\n".join(rows + ["NATIVE DISCOVERY FAULTS PASS connections=1 refused=7 identify=8 interleaved=1 uncorrelated_reject=1 requests=24"])
        MODULE.accept_fault_output(output)
        for invalid in (output.replace(rows[6] + "\n", ""), output.replace("identify=8", "identify=7"),
                        output.replace("generation=3 pages=2", "generation=3 pages=3"),
                        output.replace("interleaved=1", "interleaved=0"),
                        output.replace("uncorrelated_reject=1", "uncorrelated_reject=0")):
            with self.assertRaises(RuntimeError):
                MODULE.accept_fault_output(invalid)

    def test_mutation_evidence_requires_every_changed_empty_and_restored_generation(self):
        rows = [f"MUTATED generation={generation} scopes={scopes} pages={pages} attributes={attributes}"
                for generation, scopes, pages, attributes in ((1, 2, 4, 2), (2, 2, 5, 3), (3, 1, 2, 0), (4, 0, 1, 0), (5, 2, 4, 2))]
        output = "\n".join(rows + ["NATIVE MUTATING DISCOVERY PASS connections=1 generations=5 requests=23"])
        MODULE.accept_mutating_output(output)
        for invalid in (output.replace(rows[3] + "\n", ""), output.replace("requests=23", "requests=22"),
                        output.replace("generation=2 scopes=2", "generation=2 scopes=1")):
            with self.assertRaises(RuntimeError):
                MODULE.accept_mutating_output(invalid)

    def test_complete_generations_and_identity_are_required(self):
        rows = [f"OBSERVED generation={generation} scopes=2 pages=9 attributes=266 hash=42\n"
                for generation in (1, 2, 4)]
        marker = ("CONFIGURED generation=1 scopes=2 pages=8 attributes=266 hash=42\n"
                  "NATIVE DISCOVERY QUOTA PASS retained=2 partial_publications=0\n"
                  "NATIVE DISCOVERY NEGATIVE PASS correlated=2 identify=2\n"
                  "NATIVE DISCOVERY REFRESH PASS requests=1102 milliseconds=2400\n")
        MODULE.accept_output("".join(rows) + marker)
        for invalid in ("".join(rows[:2]) + marker, "".join(rows),
                        "".join(rows).replace("generation=4", "generation=3") + marker,
                        "".join(rows).replace("pages=9", "pages=2") + marker,
                        "".join(rows[:2]) + rows[2].replace("hash=42", "hash=43") + marker,
                        "".join(rows) + marker.replace("CONFIGURED generation=1", "CONFIGURED generation=2"),
                        "".join(rows) + marker.replace("retained=2", "retained=1"),
                        "".join(rows) + marker.replace("identify=2", "identify=1")):
            with self.assertRaises(RuntimeError):
                MODULE.accept_output(invalid)


if __name__ == "__main__":
    unittest.main()
