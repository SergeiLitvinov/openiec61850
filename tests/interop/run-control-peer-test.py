"""Pinned public C control client against the original caller-owned Rust MMS server."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def execute(arguments, env=None, timeout=240):
    result = subprocess.run(arguments, cwd=ROOT, env=env, capture_output=True, text=True,
                            errors="replace", creationflags=FLAGS, timeout=timeout)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + "\n" + result.stdout[-12000:] + result.stderr[-12000:])
    return result.stdout


def main():
    if sys.platform not in ("win32", "linux"):
        raise RuntimeError("Control comparison requires Windows GNU or Linux")
    windows = sys.platform == "win32"
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected comparison revision")
    if execute(["git", "-C", str(source), "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Comparison build has the wrong source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    destination = ROOT / "target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / ("upstream_control_client.exe" if windows else "upstream_control_client")
    platform_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_control_client.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a")] + platform_libs + ["-o", str(peer)])
    print(f"PEER {PIN} CLIENT SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    env = dict(os.environ, OPENIEC61850_CONTROL_PEER=str(peer))
    if sys.argv[1:] == ["--paired-outcomes"]:
        from independent_mms import build_peer
        env["OPENIEC61850_INDEPENDENT_CONTROL"] = build_peer("control-client")
        output = execute(["cargo", "test", "--locked", "-p", "openiec61850-mms", "--all-features",
                          "--test", "caller_control_service", "paired_control_outcomes", "--",
                          "--ignored", "--nocapture"], env)
        if (output.count("PASS caller CO profile ") != 56 or
                "OPENIEC61850_INDEPENDENT_CONTROL CONTROL PASS" not in output):
            raise RuntimeError("Incomplete paired control checks")
        print(output)
        return
    output = execute(["cargo", "test", "--locked", "-p", "openiec61850-mms", "--all-features",
                   "--test", "caller_control_service", "pinned_upstream_control_client", "--",
                   "--ignored", "--nocapture"], env)
    for profile in ("direct", "sbo", "direct-enhanced", "sbo-enhanced", "cancel", "negative",
                    "reject", "denied", "mismatch", "operate-without-selection", "mixed", "named", "named-read",
                    "scheduled-direct", "scheduled-sbo", "scheduled-enhanced", "scheduled-sbo-enhanced",
                    "scheduled-invalid-activation",
                    "scheduled-cancel", "scheduled-cancel-fingerprint-direct",
                    "scheduled-cancel-fingerprint-sbo", "scheduled-fail", "multiple", "multiple-negative",
                    "disconnect-cancel", "disconnect-retain"):
        if (f"CLIENT {profile} PASS" not in output
                or f"PASS caller CO profile {profile} calls=" not in output):
            raise RuntimeError(f"Missing successful independent profile {profile}\n" + output[-12000:])
    if output.count("test result: ok. 1 passed; 0 failed") != 1:
        raise RuntimeError("Expected one executed external peer test\n" + output[-12000:])
    print(output, flush=True)
    fixed = execute(["cargo", "test", "--locked", "-p", "openiec61850-server", "--lib",
                     "pinned_upstream_fixed_control_diagnostics", "--", "--ignored", "--nocapture"], env)
    if (any(f"CLIENT {profile} PASS" not in fixed
            for profile in ("fixed-diagnostics", "fixed-duplicate-number", "fixed-scheduled-termination",
                            "fixed-selected-setting", "fixed-selected-log", "fixed-sbo-isolation",
                            "fixed-discovery-refusal", "fixed-discovery-exact"))
            or "test result: ok. 1 passed; 0 failed" not in fixed):
        raise RuntimeError("Missing fixed-server CO, SGCB, LCB or discovery peer result\n" + fixed[-12000:])
    print(fixed, flush=True)


if __name__ == "__main__":
    main()
