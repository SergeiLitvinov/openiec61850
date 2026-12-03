"""Independent pinned SNTP public-API comparison; never changes a host clock."""
from pathlib import Path
import argparse
import hashlib
import os
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"


def run(args, *, env=None):
    result = subprocess.run([str(x) for x in args], cwd=ROOT, env=env, text=True,
                            capture_output=True, errors="replace", timeout=240)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, args)) + "\n" + result.stdout[-12000:] + result.stderr[-12000:])
    return result.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    source = ROOT / ".standards/upstream/libiec61850"
    if run(["git", "-C", source, "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Wrong upstream comparison revision")
    if run(["git", "-C", source, "status", "--porcelain"]).strip():
        raise RuntimeError("Upstream comparison source must be clean")
    build = ROOT / "target/r-session-upstream"
    cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in cache.casefold():
        raise RuntimeError("Wrong upstream build identity")
    run(["cmake", "--build", build, "--target", "iec61850", "hal", "--parallel", "2"])
    symbols = run(["nm", "-g", "--defined-only", build / "src/libiec61850.a"])
    required = ("create", "getHandleSet", "addServer", "setPollInterval", "setUserCallback", "isSynchronized", "start", "stop", "destroy")
    for suffix in required:
        if not re.search(r"\bSNTPClient_" + suffix + r"$", symbols, re.MULTILINE):
            raise RuntimeError("Missing public SNTP symbol: " + suffix)
    # Headers declare these two setters but the pinned archive does not define them.
    for suffix in ("setLocalAddress", "setLocalPort"):
        if re.search(r"\bSNTPClient_" + suffix + r"$", symbols, re.MULTILINE):
            raise RuntimeError("Pinned SNTP symbol boundary changed; review comparison")
    print("SNTP PUBLIC SYMBOLS implemented=9 declared_missing=2", flush=True)
    output = ROOT / "target/interop/upstream_sntp_peer.exe"
    output.parent.mkdir(exist_ok=True)
    includes = [build / "config", source / "hal/inc", source / "src/common/inc",
                source / "src/mms/inc", source / "src/iec61850/inc"]
    run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
        + ["-I" + str(path) for path in includes]
        + ["-Wl,--wrap=UdpSocket_create", "-Wl,--wrap=UdpSocket_bind", "-Wl,--wrap=UdpSocket_receiveFrom",
           ROOT / "tests/interop/upstream_sntp_peer.c", build / "src/libiec61850.a",
           build / "hal/libhal.a", "-lws2_32", "-lwinmm", "-liphlpapi", "-lbcrypt", "-o", output])
    # Defence in depth: the executable must not import an OS clock mutation entrypoint.
    imports = run(["objdump", "-p", output])
    if re.search(r"\b(?:SetSystemTime|SetLocalTime|NtSetSystemTime)\b", imports):
        raise RuntimeError("Peer links a forbidden host-clock setter")
    print(f"SNTP PEER {PIN} SHA256 {hashlib.sha256(output.read_bytes()).hexdigest()}", flush=True)
    if args.build_only:
        return
    env = dict(os.environ, OPENIEC61850_SNTP_PEER=str(output))
    evidence = run(["cargo", "test", "--locked", "-p", "openiec61850-sntp", "--test",
                    "upstream_peer", "--", "--ignored", "--nocapture", "--test-threads=1"], env=env)
    if "SNTP PUBLIC PEER MATRIX PASS" not in evidence or "test result: ok. 1 passed; 0 failed" not in evidence:
        raise RuntimeError("Incomplete SNTP peer evidence: " + evidence[-12000:])
    if "SNTP RAW HAL SOURCE REFUSAL CONFIRMED" not in evidence or evidence.count("SNTP-OBS ") != 21:
        raise RuntimeError("Incomplete SNTP source/behavior profile matrix")
    for version in (3, 4):
        marker = f"SNTP-MULTI v{version} Rust quorum/loss/recovery PASS upstream last-server retry/delayed reply PASS"
        if evidence.splitlines().count(marker) != 1:
            raise RuntimeError(f"Missing multi-source SNTP v{version} comparison")
    print(evidence, end="", flush=True)


if __name__ == "__main__":
    main()
