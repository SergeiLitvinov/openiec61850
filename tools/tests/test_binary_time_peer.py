"""BinaryTime evidence framing cannot claim missing/repeated independent cases."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2]/"tests/interop/run-binary-time-peer-test.py"
SPEC = importlib.util.spec_from_file_location("binary_time_peer", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class BinaryTimeEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = [f"B 6 {day} {ms} {441763200000+day*86400000+ms} 8c06000000000000" for day in range(65536) for ms in (0, 86399999)]
        cls.lines += [f"B 4 0 {ms} {ms} 8c0400000000" for ms in (0, 1, 86399999)]
        cls.lines.append("END 131072 3")

    def test_complete_sequence_accepts(self):
        MODULE.validate_vectors("\n".join(self.lines))

    def test_repeated_truncated_or_inconsistent_vectors_refuse(self):
        for index, replacement in ((1,self.lines[0]), (131072,self.lines[0]), (0,self.lines[0][:-2]), (0,self.lines[0].replace("441763200000", "0"))):
            lines = self.lines.copy()
            lines[index] = replacement
            with self.subTest(index=index), self.assertRaises(ValueError):
                MODULE.validate_vectors("\n".join(lines))

    def test_missing_end_extra_or_wrong_totals_refuse(self):
        for lines in (self.lines[:-1], self.lines+["extra"], self.lines[:-1]+["END 131071 3"]):
            with self.assertRaises(ValueError):
                MODULE.validate_vectors("\n".join(lines))


if __name__ == "__main__":
    unittest.main()
