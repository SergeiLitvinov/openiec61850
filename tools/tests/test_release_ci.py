"""Release acceptance rejects missing, skipped, stale or superseded results."""
import unittest

from tools.check_release_ci import REQUIRED, SDK_STEPS, verify


class Promotion(unittest.TestCase):
    def setUp(self):
        self.run = dict(id=100, run_number=1, run_attempt=1, head_branch="v0.0.1",
                        head_sha="abc", event="push", head_repository={"full_name": "a/b"},
                        status="completed", conclusion="success")
        self.jobs = [dict(name=n, conclusion="success") for n in REQUIRED]
        for job in self.jobs:
            if job["name"] in SDK_STEPS:
                job["steps"] = [dict(name=SDK_STEPS[job["name"]], conclusion="success")]
        self.latest = self.run.copy()
        self.runs = [self.run]

    def get(self, url):
        if "/workflows/" in url:
            return {"workflow_runs": self.runs}
        if "/jobs?" in url:
            return {"jobs": self.jobs, "total_count": len(self.jobs)}
        return self.latest

    def check(self):
        verify("a/b", "v0.0.1", "abc", self.get)

    def test_success(self):
        self.check()

    def test_missing_and_skipped(self):
        self.jobs[-1]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            self.check()
        self.jobs.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_skipped_sdk(self):
        next(j for j in self.jobs if "steps" in j)["steps"][0]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            self.check()

    def test_unrelated_revision(self):
        self.run["head_sha"] = "def"
        with self.assertRaises(ValueError):
            self.check()

    def test_pending_rerun(self):
        self.latest["run_attempt"] = 2
        with self.assertRaises(ValueError):
            self.check()

    def test_newer_failure(self):
        self.runs.append(dict(self.run, run_number=2, conclusion="failure"))
        with self.assertRaises(ValueError):
            self.check()
