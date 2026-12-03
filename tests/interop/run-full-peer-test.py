"""Run the complete local peer suite, retaining every actual outcome (including failures)."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from peer_environment import PeerEnvironmentError, require_loopback_tcp

ROOT = Path(__file__).resolve().parents[2]
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
PROFILES = ("status", "settings", "control", "streaming", "lcb", "caller-rcb",
            "caller-settings", "setting-declarations", "brcb-history", "report", "owned-report", "file", "discovery-refresh",
            "model-publication", "named-report-group", "r-session", "iec-values",
            "binary-time", "scl-binding")


def jobs():
    def ps(script, *args):
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                f"tests/interop/{script}.ps1", *args]

    result = [("build-peer", ps("build-upstream-peer"))]
    result += [(name, [sys.executable, f"tests/interop/run-{name}-peer-test.py",
                      *(["--managed"] if name == "r-session" else [])]) for name in PROFILES]
    result += [("selected-access", [sys.executable, "tests/interop/run-selected-peer-test.py"]),
               ("managed-services", [sys.executable, "tests/interop/run-managed-services-peer-test.py"]),
               ("native-files", [sys.executable, "tests/interop/run-native-files-peer-test.py"]),
               ("file-resource-attribution", [sys.executable, "tests/interop/run-file-resource-peer-test.py"]),
               ("managed-discovery", [sys.executable, "tests/interop/run-discovery-refresh-peer-test.py", "--managed-only"]),
               ("native-scl-report", [sys.executable, "tests/interop/run-scl-report-test.py"]),
               ("service-graph", [sys.executable, "tests/interop/run-setting-declarations-peer-test.py", "--graph"]),
               ("live-service-graph", [sys.executable, "tests/interop/run-setting-declarations-peer-test.py", "--live"]),
               ("setting-events", [sys.executable, "tests/interop/run-setting-events-peer-test.py"]),
               ("setting-history", [sys.executable, "tests/interop/run-setting-events-peer-test.py", "--history"]),
               ("named-setting-history", [sys.executable, "tests/interop/run-setting-events-peer-test.py", "--qualified"]),
               ("reengineered-setting-history", [sys.executable, "tests/interop/run-setting-events-peer-test.py", "--reengineer"])]
    result += [("baseline-" + name, ps("run-peer-test", "-Client", name)) for name in
               ("mms_read", "mms_browse", "mms_dataset", "mms_abort", "mms_types",
                "mms_discover", "ied_application", "ied_async")]
    result += [("reverse-" + name, ps("run-reverse-peer-test", *args)) for name, args in (
        ("normal", ()), ("types", ("-Types",)), ("floats", ("-Floats",)), ("octets", ("-Octets",)),
        ("strict-conclude-peer-limit", ("-ConcludeRefusal", "-ExpectStrictPeerTimeout")),
        ("async-strict-conclude-peer-limit", ("-ConcludeRefusal", "-AsyncConclude", "-ExpectStrictPeerTimeout")),
        ("primitive-conclude", ("-ConcludeRefusal", "-PrimitiveConcludeError")),
        ("async-primitive-conclude", ("-ConcludeRefusal", "-AsyncConclude", "-PrimitiveConcludeError")))]
    result += [("owned-" + name, ps("run-owned-server-test", *args)) for name, args in
               (("normal", ()), ("silent", ("-SilentPeer",)))]
    result += [("owned-report-pressure", [sys.executable, "tests/interop/run-owned-report-peer-test.py", "--pressure"])]
    result += [("owned-report-disconnect", [sys.executable, "tests/interop/run-owned-report-peer-test.py", "--disconnect"])]
    result += [("owned-report-wire-pdu", [sys.executable, "tests/interop/run-owned-report-peer-test.py", "--wire-pdu"])]
    result += [("owned-report-kernel", [sys.executable, "tests/interop/run-owned-report-peer-test.py", "--kernel"])]
    result += [("publisher-transactions", [sys.executable, "tests/interop/run-publisher-transactions-peer-test.py"])]
    result += [("multicast-schema", [sys.executable, "tests/interop/run-multicast-schema-peer-test.py"])]
    result += [("tls-mms", ["pwsh", "-NoProfile", "-File", "tests/interop/run-tls-test.ps1"])]
    return result


def write_summary(path, planned, results, environment_error=None):
    """Publish one complete observation; completion is distinct from acceptance."""
    passed = sum(row["exit"] == 0 for row in results)
    complete = len(results) == planned and environment_error is None
    payload = {"complete": complete, "all_passed": complete and planned > 0 and passed == planned,
               "planned": planned, "executed": len(results), "passed": passed,
               "failed": len(results) - passed, "results": results}
    if environment_error is not None:
        payload["environment_error"] = environment_error
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=path.name + ".", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(payload, stream, indent=2)
            stream.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    available = jobs()
    # The full LCB job already includes this subset.
    journal_subset = ("live-journal", [sys.executable, "tests/interop/run-lcb-peer-test.py", "--live-journal-only"])
    parser.add_argument("--job", action="append", choices=[name for name, _ in available] + [journal_subset[0]],
                        help="Run only the named job (repeatable); rebuilds the peer first")
    parser.add_argument("--list", action="store_true", help="List the exact jobs without running them")
    args = parser.parse_args()
    if args.job and journal_subset[0] in args.job and "lcb" not in args.job:
        available.append(journal_subset)
    selected = [(name, command) for name, command in available
                if not args.job or name == "build-peer" or name in args.job]
    if args.list:
        for name, command in selected:
            print(name + ": " + " ".join(command))
        return
    if os.name != "nt":
        raise RuntimeError("This complete peer suite requires Windows GNU")
    output = ROOT / ("target/selected-peer-jobs" if args.job else "target/full-peer")
    output.mkdir(parents=True, exist_ok=True)
    results = []
    summary = output / "summary.json"
    write_summary(summary, len(selected), results)
    try:
        require_loopback_tcp()
    except PeerEnvironmentError as error:
        write_summary(summary, len(selected), [], str(error))
        raise
    examples = [name.removeprefix("baseline-") for name, _ in selected
                if name.startswith("baseline-")]
    selected_names = {name for name, _ in selected}
    if "report" in selected_names:
        examples.append("mms_report_close")
    if selected_names & {"owned-normal", "owned-silent"}:
        examples.extend(("scl_multi_server", "scl_observer", "scl_client"))
    if any(name.startswith("reverse-") for name, _ in selected):
        examples.extend(("scl_server", "scl_conclude_server", "scl_conclude_compat_server"))
    for name, command in selected:
        print("START " + name, flush=True)
        started = time.monotonic()
        log = output / (name + ".log")
        try:
            with log.open("w", encoding="utf-8") as stream:
                process = subprocess.run(command, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                         timeout=1800, creationflags=FLAGS)
                if name == "build-peer" and process.returncode == 0 and examples:
                    process = subprocess.run(
                        ["cargo", "build", "--locked", "-p", "openiec61850-server",
                         *(flag for example in examples for flag in ("--example", example))],
                        cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                        timeout=1800, creationflags=FLAGS)
            code = process.returncode
        except (OSError, subprocess.TimeoutExpired) as error:
            code = -1
            with log.open("a", encoding="utf-8") as stream:
                stream.write("\nSUPERVISOR " + repr(error) + "\n")
        results.append({"name": name, "exit": code, "seconds": round(time.monotonic()-started, 2),
                        "log": log.relative_to(ROOT).as_posix()})
        write_summary(summary, len(selected), results)
        print(("PASS " if code == 0 else "FAIL ") + name + f" {results[-1]['seconds']}s", flush=True)
        if name == "build-peer" and code:
            break  # Do not substitute stale peer executables after a failed prerequisite.
    passed = sum(row["exit"] == 0 for row in results)
    print(f"TOTAL {passed}/{len(results)} executed, {len(selected)} planned", flush=True)
    if passed != len(selected):
        sys.exit(1)


if __name__ == "__main__":
    main()
