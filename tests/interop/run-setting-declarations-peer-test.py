"""Independent public upstream client against renamed original native SGCB owners."""
from pathlib import Path
import argparse
import hashlib
import os
import re
import subprocess
import sys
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


def require_acceptance(output, graph=False, live=False):
    totals = []
    for profile in ("normal", "fragmented"):
        client = re.findall(rf"UPSTREAM SGCB DECLARATIONS PASS profile={profile} connections=3 checks=(\d+)", output)
        publications = 2 if graph else 3
        native = re.findall(rf"NATIVE SGCB DECLARATIONS PASS profile={profile} connections=3 publications={publications} requests=(\d+) activations=6", output)
        if len(client) != 1 or int(client[0]) < 100 or len(native) != 1 or int(native[0]) < 60:
            raise RuntimeError(f"Incomplete {profile} acceptance\n{output}")
        totals.append((int(client[0]), int(native[0])))
        if graph:
            for marker in (f"UPSTREAM SERVICE GRAPH PASS profile={profile} controls=1 reports=2 journal_queries=3",
                           f"NATIVE SERVICE GRAPH PASS profile={profile} publications=2 controls=1 reports=2"):
                if output.count(marker) != 1:
                    raise RuntimeError("Missing or duplicated combined graph acceptance\n" + output)
        if live:
            for participant in ("UPSTREAM", "NATIVE"):
                marker = f"{participant} LIVE GRAPH PASS profile={profile} urcb=2 records=2"
                if output.count(marker) != 1:
                    raise RuntimeError("Missing or duplicated live graph acceptance\n" + output)
    if totals[0] != totals[1]:
        raise RuntimeError("Fragmentation changed successful checks or request dispatch count\n" + output)
    if live and re.findall(r"NATIVE JOURNAL CHECKPOINT RESTORED records=(\d+)", output) != ["1", "2", "1", "2"]:
        raise RuntimeError("Expected both journal restores in each transport profile\n" + output)
    if output.count("test result: ok. 1 passed; 0 failed") != 1:
        raise RuntimeError("Expected exactly one executed comparison test\n" + output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--graph", action="store_true", help="Joint original CO/SGCB/BRCB/LCB/catalog/history graph")
    mode.add_argument("--live", action="store_true", help="Joint graph with fresh URCB and nonempty routed journal")
    mode.add_argument("--all-profiles", action="store_true", help="Run declarations and both integrated IED profiles")
    parser.add_argument("--paired", action="store_true", help="observe integrated transactions with a second MMS client")
    args = parser.parse_args()
    if args.paired and not (args.all_profiles or args.graph or args.live):
        parser.error("--paired requires an integrated profile")
    env = dict(os.environ)
    env.pop("OPENIEC_GRAPH_OBSERVER", None)
    if args.paired:
        from independent_mms import build_peer
        env["OPENIEC_GRAPH_OBSERVER"] = str(build_peer("graph-observer"))
    windows = sys.platform == "win32"
    if not windows and sys.platform != "linux":
        raise RuntimeError("The comparison uses a pinned Windows GNU or Linux build")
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
    peer = destination / ("upstream_setting_declarations_client.exe" if windows else "upstream_setting_declarations_client")
    platform_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_setting_declarations_client.c"),
               str(build / "src/libiec61850.a"), str(build / "hal/libhal.a")]
            + platform_libs + ["-o", str(peer)])
    print(f"PEER {PIN} CLIENT SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    profiles = (
        ("setting_declarations", not (args.graph or args.live)),
        ("service_graph", args.graph),
        ("live_service_graph", args.live),
    )
    for profile, selected in profiles:
        if not (selected or args.all_profiles):
            continue
        output = execute(["cargo", "test", "--locked", "-p", "openiec61850-ffi", "--all-features",
                          "--test", "arena_client", "pinned_upstream_native_" + profile, "--",
                          "--ignored", "--nocapture", "--test-threads=1"],
                         dict(env, OPENIEC61850_SETTING_DECLARATIONS_CLIENT=str(peer)))
        require_acceptance(output, profile != "setting_declarations", profile == "live_service_graph")
        if args.paired and profile != "setting_declarations":
            live = str(profile == "live_service_graph").lower()
            for fragmented in ("true", "false"):
                marker = f"INDEPENDENT GRAPH PASS fragmented={fragmented} live={live} checkpoints=6 active=1"
                if output.count(marker) != 1:
                    raise RuntimeError("Missing independent acceptance " + marker)
        print(output, flush=True)


if __name__ == "__main__":
    main()
