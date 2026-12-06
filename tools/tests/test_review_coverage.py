import unittest

from tools.review_coverage import review


class SourceCoverage(unittest.TestCase):
    def test_union_across_binaries_and_paths(self):
        rows = [
            "SF:/tmp/crates/a/src/x.rs", "DA:1,0", "DA:2,0", "end_of_record",
            r"SF:C:\repo\crates\a\src\x.rs", "DA:1,3,checksum", "end_of_record",
            "SF:crates/a/tests/test.rs", "DA:3,1", "end_of_record",
        ]
        counts, missed = review(rows, {"a"})
        self.assertEqual(counts, {"a": [1, 2]})
        self.assertEqual(missed, [(1, "a/src/x.rs")])

    def test_rejects_empty_partial_and_invalid_reports(self):
        source = "SF:crates/a/src/lib.rs"
        for rows in ([], ["DA:1,1"], [source, "DA:1,1"], [source, source],
                     [source, "DA:1,0", "end_of_record"],
                     [source, "DA:0,2", "end_of_record"],
                     [source, "DA:1,-1", "end_of_record"]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                review(rows, {"a"})
        with self.assertRaises(ValueError):
            review([source, "DA:1,1", "end_of_record"], {"a", "b"})
