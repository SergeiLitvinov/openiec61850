"""Scalar comparison evidence must cover each declared case, not only claim a final count."""
import importlib.util
from pathlib import Path
import unittest
PATH=Path(__file__).resolve().parents[2]/"tests/interop/run-iec-values-peer-test.py"
SPEC=importlib.util.spec_from_file_location("iec_values_peer",PATH)
MODULE=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ScalarPeerEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Framing/coverage fixtures only: native consumer independently verifies real wire bytes.
        cls.lines=[f"Q {i} 0 8403030000" for i in range(8192)]
        cls.lines += [f"T {s} {f} {q} 0 0 0 0 0 91080000000000000000" for s in (0,1,0x7fffffff,0x80000000,0xffffffff) for f in (0,1,0x800000,0xffffff) for q in range(256)]
        cls.lines.append("END 8192 5120")

    def test_full_declared_sequence_is_accepted(self):
        MODULE.validate_vectors("\n".join(self.lines)+"\n")

    def test_duplicate_or_out_of_order_cases_cannot_replace_coverage(self):
        for target,source in ((1,0),(8192+1,8192),(8192+256,8192),(8192+1024,8192)):
            lines=self.lines.copy(); lines[target]=lines[source]
            with self.subTest(target=target),self.assertRaises(ValueError):
                MODULE.validate_vectors("\n".join(lines))

    def test_missing_totals_truncated_bytes_and_extra_lines_refuse(self):
        for lines in (self.lines[:-1],self.lines+["extra"],self.lines[:-1]+["END 8192 5119"], [self.lines[0][:-2]]+self.lines[1:]):
            with self.assertRaises(ValueError):
                MODULE.validate_vectors("\n".join(lines))


if __name__=="__main__":
    unittest.main()
