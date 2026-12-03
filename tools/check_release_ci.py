"""Require completed checks for the exact tag and commit before promotion."""

import json
import os
import subprocess
from urllib.parse import urlencode

REQUIRED = {
    "Linux GNU", "macOS", "Windows GNU (MSYS2)", "Linux coverage",
    "Linux AddressSanitizer", "Linux fuzz smoke (ASan)",
    *(f"Linux Miri ({suite})" for suite in (
        "ber-osi", "caller-mms", "caller-server", "control-publication", "datagrams",
    )),
}


SDK_STEPS = {
    "Linux GNU": "Reproduce the Linux SDK from two clean builds",
    "Windows GNU (MSYS2)": "Reproduce the Windows GNU SDK from two clean builds",
}


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def verify(repo, tag, sha, get=api):
    root = f"repos/{repo}/actions"
    query = urlencode(dict(head_sha=sha, branch=tag, per_page=100))
    for workflow in ("ci.yml", "docs.yml"):
        runs = get(f"{root}/workflows/{workflow}/runs?{query}")["workflow_runs"]
        eligible = [run for run in runs if run["head_sha"] == sha
                    and run["head_branch"] == tag and run["event"] in ("push", "workflow_dispatch")
                    and run["head_repository"]["full_name"] == repo]
        if not eligible:
            raise ValueError(f"No {workflow} run for {tag} at {sha}")
        run = max(eligible, key=lambda r: r["run_number"])
        if run["status"] != "completed" or run["conclusion"] != "success":
            raise ValueError(f"{workflow}: latest run has not passed")
        # A successful workflow can still contain skipped jobs.
        path = f"{root}/runs/{run['id']}/jobs?filter=latest&per_page=100"
        result = get(path)
        jobs = result["jobs"]
        if len(jobs) != result["total_count"]:
            raise ValueError("Incomplete job inventory")
        required = REQUIRED if workflow == "ci.yml" else {job["name"] for job in jobs}
        if not required:
            raise ValueError("Empty job inventory")
        for name in sorted(required):
            matches = [job for job in jobs if job["name"] == name]
            if len(matches) != 1 or matches[0]["conclusion"] != "success":
                raise ValueError(f"Missing, skipped or unsuccessful job: {name}")
            if workflow == "ci.yml" and name in SDK_STEPS:
                completed = [s["conclusion"] for s in matches[0]["steps"]
                             if s["name"] == SDK_STEPS[name]]
                if completed != ["success"]:
                    raise ValueError(f"SDK reproduction did not pass: {name}")
        current = get(f"{root}/runs/{run['id']}")
        if (current["run_attempt"] != run["run_attempt"] or current["status"] != "completed"
                or current["conclusion"] != "success"):
            raise ValueError("Workflow changed during verification")
        print(f"{workflow}: run {run['id']}, attempt {run['run_attempt']}, {sha}")


if __name__ == "__main__":
    verify(os.environ["GITHUB_REPOSITORY"], os.environ["RELEASE_TAG"],
           subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
