"""Independent pinned public C-client comparison for caller-owned multi-RCB control."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"


def execute(arguments, env=None):
    result = subprocess.run(arguments, cwd=ROOT, env=env, capture_output=True, text=True,
                            errors="replace", timeout=240,
                            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-12000:] + result.stderr[-12000:])
    return result.stdout


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paired", action="store_true")
    args = parser.parse_args()
    if sys.platform not in ("win32", "linux"):
        raise RuntimeError("RCB comparison requires Windows GNU or Linux")
    windows = sys.platform == "win32"
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected comparison revision")
    if execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Comparison build has the wrong source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    destination = ROOT / "target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / ("upstream_caller_rcb_client.exe" if windows else "upstream_caller_rcb_client")
    platform_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_caller_rcb_client.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a")] + platform_libs + ["-o", str(peer)])
    print(f"PEER {PIN} CLIENT SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    run_profiles(peer, "")
    if args.paired:
        from independent_mms import build_peer
        run_profiles(build_peer("rcb-client"), "INDEPENDENT ")


def run_profiles(peer, prefix):
    output = execute(["cargo", "test", "--locked", "-p", "openiec61850-mms", "--all-features",
                      "--test", "caller_rcb_group", "pinned_upstream_rcb_group_client", "--", "--ignored", "--nocapture"],
                     dict(os.environ, OPENIEC61850_CALLER_RCB_CLIENT=str(peer)))
    for profile in ("cycle", "attributes", "rollback", "named-aa", "named-domain", "named-vmd", "mixed-data", "mixed-partial", "joint-producers"):
        if output.count(f"{prefix}CALLER-RCB {profile} PASS") != 1:
            raise RuntimeError(f"Missing independent profile {profile}\n" + output[-12000:])
    if output.count("test result: ok. 1 passed; 0 failed") != 1:
        raise RuntimeError("Expected one executed external peer test\n" + output[-12000:])
    print(output, flush=True)


if __name__ == "__main__":
    main()
