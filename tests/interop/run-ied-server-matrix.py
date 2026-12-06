"""R7.1 reference software servers. Local peers only, no devices or publication."""
from pathlib import Path
import argparse
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
JOBS = {
    "publication": ("model-publication",),
    "named-reports": ("named-report-group",),
    "status-files": ("status",),
    "roles": ("status", "--scl-role"),
    "settings": ("caller-settings",),
    "reports": ("caller-rcb",),
    "control": ("control",),
    "journals": ("setting-events", "--all-profiles"),
    "integrated": ("setting-declarations", "--all-profiles"),
    "editions": ("owned-report", "--wire-pdu"),
    "mutual-tls": ("status", "--native-tls", "--parallel-crl", "--late-crl"),
}


# Each entry keeps the upstream baseline and adds the second client's checks.
PAIRED = {
    "publication": [("--paired",)],
    "named-reports": [("--paired",)],
    "status-files": [("--independent-status",), ("--paired-files",)],
    "roles": [("--independent-role",)],
    "settings": [(), ("--paired-activation",), ("--paired-groups",)],
    "reports": [("--paired",)],
    "control": [(), ("--paired-outcomes",)],
    "journals": [("--all-profiles", "--paired")],
    "integrated": [("--all-profiles", "--paired")],
    "editions": [("--wire-pdu", "--independent-editions"), ("--independent-delivery",), ("--paired-journal",)],
    "mutual-tls": [JOBS["mutual-tls"][1:], ("--paired-tls",)],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", choices=JOBS, action="append", help="Repeat selected jobs only")
    parser.add_argument("--paired", action="store_true", help="include the pinned independent MMS client in every job")
    options = parser.parse_args()
    selected = options.job
    source = ROOT / ".standards/upstream/libiec61850"
    def git(*args):
        return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        raise SystemExit("Expected clean pinned upstream checkout")
    failures = []
    for job in selected or JOBS:
        runner, *args = JOBS[job]
        print("BEGIN", job, flush=True)
        failed = False
        for flags in PAIRED[job] if options.paired else [args]:
            print("RUN", runner, *flags, flush=True)
            result = subprocess.run([sys.executable, f"tests/interop/run-{runner}-peer-test.py", *flags], cwd=ROOT)
            failed |= result.returncode != 0
        print("RESULT", job, int(failed), flush=True)
        if failed:
            failures.append(job)
    if failures:
        raise SystemExit("Failed: " + ", ".join(failures))
    print("R7.1 paired" if options.paired else "R7.1", "subset" if selected else "matrix", "PASS", PIN)


if __name__ == "__main__":
    main()
