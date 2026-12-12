"""Release acceptance rejects missing, skipped, stale or superseded results."""
import unittest

from tools.check_release_ci import APPLE_JOB, PACKAGE_STEPS, REQUIRED, SDK_STEPS, verify


class Promotion(unittest.TestCase):
    def setUp(self):
        self.run = dict(id=100, run_number=1, run_attempt=1, head_branch="v0.0.1",
                        head_sha="abc", event="push", head_repository={"full_name": "a/b"},
                        status="completed", conclusion="success")
        self.jobs = [dict(name=n, conclusion="success") for n in REQUIRED]
        for job in self.jobs:
            if job["name"] in SDK_STEPS:
                job["steps"] = [dict(name=step, conclusion="success") for step in SDK_STEPS[job["name"]]]
        self.latest = self.run.copy()
        self.runs = [self.run]
        self.sdk_runs = [dict(self.run, id=102)]
        self.sdk_jobs = [dict(name=name, conclusion="success",
                              steps=[dict(name=step, conclusion="success") for step in steps])
                         for name, steps in PACKAGE_STEPS.items()]
        self.sdk_jobs.append(dict(name="publish", conclusion="skipped"))

    def get(self, url):
        if "/workflows/docs.yml/" in url:
            return {"workflow_runs": [dict(self.run, id=101)]}
        if "/workflows/sdk.yml/" in url:
            return {"workflow_runs": self.sdk_runs}
        if "/workflows/" in url:
            return {"workflow_runs": self.runs}
        if "/jobs?" in url:
            jobs = self.jobs
            if "/101/" in url:
                jobs = [dict(name=n, conclusion="success") for n in ("documentation", "windows-sdk-documents")]
            if "/102/" in url:
                jobs = self.sdk_jobs
            return {"jobs": jobs, "total_count": len(jobs)}
        return self.latest

    def check(self):
        verify("a/b", "v0.0.1", "abc", self.get)

    def test_success(self):
        self.check()

    def test_apple_workspace_and_download_are_mandatory(self):
        for name in ("macOS", APPLE_JOB):
            job = next(item for item in self.jobs if item["name"] == name)
            for step in job["steps"]:
                with self.subTest(name=name, step=step["name"]):
                    step["conclusion"] = "skipped"
                    with self.assertRaises(ValueError):
                        self.check()
                    step["conclusion"] = "success"
            self.jobs.remove(job)
            with self.assertRaises(ValueError):
                self.check()
            self.jobs.append(job)

    def test_sdk_acceptance_must_match_tag_and_commit(self):
        for change in ({"head_sha": "other"}, {"head_branch": "main"},
                       {"head_repository": {"full_name": "other/fork"}},
                       {"conclusion": "failure"}, {"status": "in_progress"}):
            with self.subTest(change=change):
                self.sdk_runs = [dict(self.run, id=102, **change)]
                with self.assertRaises(ValueError):
                    self.check()
        self.sdk_runs = []
        with self.assertRaises(ValueError):
            self.check()

    def test_preview_or_incomplete_download_cannot_qualify(self):
        for job in self.sdk_jobs[:-1]:
            for step in job["steps"]:
                with self.subTest(job=job["name"], step=step["name"]):
                    step["conclusion"] = "skipped"
                    with self.assertRaises(ValueError):
                        self.check()
                    step["conclusion"] = "success"
        self.sdk_jobs.pop(2)
        with self.assertRaises(ValueError):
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
