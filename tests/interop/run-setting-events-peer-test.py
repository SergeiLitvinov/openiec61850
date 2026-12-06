"""Independent SGCB event publication into native reports and shared journals."""
from pathlib import Path
import argparse
import sys
import hashlib
import os
import re
import subprocess
from peer_environment import require_loopback_tcp

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def execute(arguments, env=None):
    result = subprocess.run(arguments, cwd=ROOT, env=env, capture_output=True,
                            text=True, errors="replace", creationflags=FLAGS, timeout=240)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-16000:] + result.stderr[-16000:])
    return result.stdout


def require_acceptance(output, history=False, qualified=False, reengineer=False):
    totals = []
    for profile in ("normal", "fragmented"):
        qualified = qualified or reengineer
        kind = "HISTORY" if history or qualified else "EVENTS"
        suffix = "reports=6 records=8 replayed=3" if history or qualified else "reports=4 records=6"
        native_suffix = "activations=4 reports=6 records=8 captured=4 replayed=3" if history or qualified else "activations=3 reports=4 records=6"
        if reengineer: native_suffix += " qualified=4 epochs=2"
        elif qualified: native_suffix += " qualified=4 model_namespace=7001"
        client = re.findall(rf"UPSTREAM SETTING {kind} PASS profile={profile} connections=2 checks=(\d+) {suffix}", output)
        native_kind = "REENGINEERED SETTING HISTORY" if reengineer else "NAMED SETTING HISTORY" if qualified else f"SETTING {kind}"
        native = re.findall(rf"NATIVE {native_kind} PASS profile={profile} connections=2 requests=(\d+) {native_suffix}", output)
        if len(client) != 1 or len(native) != 1 or int(client[0]) < 100 or int(native[0]) < 25:
            raise RuntimeError("Incomplete independent setting-event acceptance\n" + output)
        if kind == "HISTORY" and output.count(f"JOURNAL PAIR PENDING profile={profile}\n") != 1:
            raise RuntimeError("Missing overlap evidence for the journal request pair\n" + output)
        totals.append((int(client[0]), int(native[0])))
        if reengineer and totals[-1] != (244, 46):
            raise RuntimeError("Missing published DataSet/order or recovery checks\n" + output)
    if totals[0] != totals[1] or output.count("test result: ok. 1 passed; 0 failed") != 1:
        raise RuntimeError("Fragmentation/replay or unexecuted-test mismatch\n" + output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--history", action="store_true", help="Persistent BRCB capture while delivery is disabled and EntryID resume")
    modes.add_argument("--qualified", action="store_true", help="Original named DataSet/model provenance for SGCB windows and persistent history")
    modes.add_argument("--reengineer", action="store_true", help="Joint model/DataSet/report/source/history publication between connections")
    modes.add_argument("--all-profiles", action="store_true", help="Run all four journal and report profiles")
    parser.add_argument("--paired", action="store_true")
    args = parser.parse_args()
    os.environ.pop("OPENIEC_EVENT_OBSERVER", None)
    if args.paired:
        from independent_mms import build_peer
        observer = build_peer("event-client")
    windows = os.name == "nt"
    if not windows and sys.platform != "linux":
        raise RuntimeError("Expected Windows GNU or Linux")
    require_loopback_tcp()
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected comparison revision")
    if execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Wrong comparison build source")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    destination = ROOT / "target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / ("upstream_setting_events_client.exe" if windows else "upstream_setting_events_client")
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_setting_events_client.c"),
               str(build / "src/libiec61850.a"), str(build / "hal/libhal.a"),
               *(["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]), "-o", str(peer)])
    print(f"PEER {PIN} CLIENT SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    profiles = (
        ("setting_events", not (args.history or args.qualified or args.reengineer)),
        ("setting_history", args.history),
        ("named_setting_history", args.qualified),
        ("reengineered_setting_history", args.reengineer),
    )
    for profile, selected in profiles:
        if not (selected or args.all_profiles):
            continue
        output = execute(["cargo", "test", "--locked", "-p", "openiec61850-ffi", "--all-features",
                          "--test", "arena_client", "pinned_upstream_native_" + profile, "--",
                          "--ignored", "--nocapture", "--test-threads=1"],
                         dict(os.environ, OPENIEC61850_SETTING_EVENTS_CLIENT=str(peer)))
        require_acceptance(output, profile == "setting_history", profile == "named_setting_history",
                           profile == "reengineered_setting_history")
        print(output, flush=True)
        if args.paired:
            output = execute(["cargo", "test", "--locked", "-p", "openiec61850-ffi", "--all-features",
                              "--test", "arena_client", "pinned_upstream_native_" + profile, "--",
                              "--ignored", "--nocapture", "--test-threads=1"],
                             dict(os.environ, OPENIEC61850_SETTING_EVENTS_CLIENT=str(observer),
                                  OPENIEC_EVENT_OBSERVER=profile))
            for transport in ("normal", "fragmented"):
                if output.count(f"INDEPENDENT EVENTS PASS {profile} {transport}") != 1:
                    raise RuntimeError("Missing event acceptance " + output)
            if output.count("test result: ok. 1 passed; 0 failed") != 1:
                raise RuntimeError(output)
            print(output, flush=True)


if __name__ == "__main__":
    main()
