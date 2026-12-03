"""Pinned public C settings client against the original caller-owned Rust MMS server."""
from pathlib import Path
import hashlib
import os
import subprocess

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
    source = ROOT / ".standards/upstream/libiec61850"
    windows = os.name == "nt"
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    git = ["git"]
    if not windows and source.as_posix().startswith("/mnt/c/"):
        git.extend(["-c", "core.filemode=false", "-c", "core.autocrlf=true"])
    git.extend(["-C", str(source)])
    if execute([*git, "rev-parse", "HEAD"]).strip() != PIN:
        raise RuntimeError("Unexpected comparison revision")
    if execute([*git, "status", "--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must be clean")
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    home = "CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()
    if home.casefold() not in (build / "CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Comparison build has the wrong source identity")
    execute(["cmake", "--build", str(build), "--target", "iec61850", "--parallel", "2"])
    destination = target / "interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer = destination / ("upstream_caller_settings_client.exe" if windows else "upstream_caller_settings_client")
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [str(ROOT / "tests/interop/upstream_caller_settings_client.c"), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a")] + (["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]) + ["-o", str(peer)])
    print(f"PEER {PIN} CLIENT SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    env = dict(os.environ, OPENIEC61850_CALLER_SETTINGS_CLIENT=str(peer),
               OPENIEC61850_CALLER_SETTINGS_CARDINALITY="exact")
    output = execute(["cargo", "test", "--locked", "-p", "openiec61850-mms", "--all-features",
                   "--test", "caller_setting_service", "--test", "caller_setting_services", "pinned_upstream_setting", "--",
                   "--ignored", "--nocapture"], env)
    for profile in ("model", "history", "application-refusal", "history-pressure",
                    "selected", "named-aa", "named-domain", "named-vmd", "parent", "parent-basic",
                    "owners", "expiry", "reconnect", "mixed", "mixed-aa", "mixed-domain", "mixed-vmd",
                    "group-steps", "group-aa", "group-domain", "group-vmd"):
        if f"CALLER-SGCB {profile} PASS" not in output:
            raise RuntimeError(f"Missing successful independent profile {profile}\n" + output[-12000:])
    if output.count("test result: ok. 1 passed; 0 failed") != 2:
        raise RuntimeError("Expected two executed external-peer tests\n" + output[-12000:])
    print(output, flush=True)
    if "CALLER-SGCB-GROUPS exact" not in output:
        raise RuntimeError("Missing exact-cardinality group evidence")
    runtime_env = dict(env, OPENIEC61850_CALLER_SETTINGS_CARDINALITY="runtime")
    runtime_output = execute(["cargo", "test", "--locked", "-p", "openiec61850-mms", "--all-features",
        "--test", "caller_setting_services", "pinned_upstream_setting_groups_client", "--",
        "--ignored", "--nocapture"], runtime_env)
    if "CALLER-SGCB-GROUPS runtime" not in runtime_output:
        raise RuntimeError("Missing runtime-cardinality group evidence")
    for profile in ("group-steps", "group-aa", "group-domain", "group-vmd"):
        if f"CALLER-SGCB {profile} PASS" not in runtime_output:
            raise RuntimeError(f"Missing runtime group profile {profile}\n" + runtime_output[-12000:])
    if runtime_output.count("test result: ok. 1 passed; 0 failed") != 1:
        raise RuntimeError("Expected one executed runtime-cardinality peer test\n" + runtime_output[-12000:])
    print(runtime_output, flush=True)



if __name__ == "__main__":
    main()
