"""Require completed checks for the exact tag and commit before promotion."""

import json
import os
import subprocess
from urllib.parse import urlencode

APPLE_JOB = "Installed binding packages (macos-15, Python 3.12)"
REQUIRED = {
    APPLE_JOB,
    "Linux GNU", "macOS", "Windows GNU (MSYS2)", "Linux coverage",
    "Linux AddressSanitizer", "Linux fuzz smoke (ASan)",
    *(f"Linux Miri ({suite})" for suite in (
        "ber-osi", "caller-mms", "caller-server", "control-publication", "datagrams",
    )),
}


SDK_STEPS = {
    "Linux GNU": ("Reproduce the Linux SDK from two clean builds",),
    "Windows GNU (MSYS2)": ("Reproduce the Windows GNU SDK from two clean builds",),
    "macOS": ("Record macOS acceptance environment", "Lint all targets", "Test workspace",
              "Test L2 recovery on Apple Silicon", "Check documentation",
              "Compile and run generated SCL consumers"),
    APPLE_JOB: ("Build and relocate native package", "Verify relocated SDK ABI on Unix",
                "Run C and C++ consumers before and after moving the SDK",
                "Build and test the installed Python wheel", "Build and test the installed NuGet package",
                "Test installed bindings against the live IED server",
                "Save verified unsigned Apple Silicon candidate",
                "Download Apple Silicon candidate by artifact ID",
                "Verify downloaded macOS ARM64 SDK"),
}
PACKAGED_PEER_STEP = "Test packaged IED clients and server against pinned upstream"
PACKAGE_STEPS = {
    "linux": (PACKAGED_PEER_STEP,),
    "windows": (PACKAGED_PEER_STEP,),
    "verify-download": ("Verify both downloaded kits against peer-tested bytes",
                        "Save cross-platform SDK review"),
}


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def verify(repo, tag, sha, get=api):
    root = f"repos/{repo}/actions"
    query = urlencode(dict(head_sha=sha, branch=tag, per_page=100))
    for workflow in ("ci.yml", "docs.yml", "sdk.yml"):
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
        required = {"ci.yml": REQUIRED, "docs.yml": {"windows-sdk-documents", "documentation"},
                    "sdk.yml": set(PACKAGE_STEPS)}[workflow]
        for name in sorted(required):
            matches = [job for job in jobs if job["name"] == name]
            if len(matches) != 1 or matches[0]["conclusion"] != "success":
                raise ValueError(f"Missing, skipped or unsuccessful job: {name}")
            steps = SDK_STEPS.get(name, ()) if workflow == "ci.yml" else ()
            if workflow == "sdk.yml":
                steps = PACKAGE_STEPS[name]
            for step in steps:
                completed = [s["conclusion"] for s in matches[0].get("steps", [])
                             if s["name"] == step]
                if completed != ["success"]:
                    raise ValueError(f"Required step did not pass: {name} / {step}")
        current = get(f"{root}/runs/{run['id']}")
        if (current["run_attempt"] != run["run_attempt"] or current["status"] != "completed"
                or current["conclusion"] != "success"):
            raise ValueError("Workflow changed during verification")
        print(f"{workflow}: run {run['id']}, attempt {run['run_attempt']}, {sha}")


if __name__ == "__main__":
    verify(os.environ["GITHUB_REPOSITORY"], os.environ["RELEASE_TAG"],
           subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
