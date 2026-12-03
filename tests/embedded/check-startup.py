#!/usr/bin/env python3
"""Generate authored SCL fixtures, execute no-alloc startup and optionally compile for Cortex-M7."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ("control", "settings", "producers", "setting_groups", "startup", "stm32_ied")


def run(*args, env=None):
    subprocess.run(args, cwd=ROOT, env=env, check=True)


def libraries(build, features, arm=False):
    command = ["cargo", "build", "--locked", "-p", "openiec61850-mms", "--no-default-features",
               "--target-dir", str(build), "--message-format=json", *features]
    if arm:
        command += ["--target", "thumbv7em-none-eabihf"]
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    artifacts = {}
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message.get("reason") == "compiler-message":
            print(message["message"].get("rendered", ""), file=sys.stderr, end="")
        if message.get("reason") == "compiler-artifact":
            for filename in message["filenames"]:
                if filename.endswith(".rlib"):
                    artifacts[message["target"]["name"].replace("-", "_")] = Path(filename)
    result.check_returncode()
    return artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm", action="store_true", help="also require thumbv7em-none-eabihf")
    parser.add_argument("--network", action="store_true", help="exercise all five generated IED families over caller-memory TCP/MMS")
    parser.add_argument("--profile", action="append", choices=PROFILES, help="select a profile for focused repair; default: all")
    parser.add_argument("--peer", type=Path, help="explicit independent device-services peer executable (host only)")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target/stm32f746-check")
    args = parser.parse_args()
    build = args.target_dir.resolve()
    device = args.profile is None or "stm32_ied" in args.profile
    features = ["--features", "embedded-ip"] if args.network or device else []
    artifacts = {False: libraries(build, features)}
    if args.arm:
        artifacts[True] = libraries(build, features, arm=True)
    with tempfile.TemporaryDirectory(prefix="caller-startup-", dir=ROOT / "target") as work:
        work = Path(work)
        for profile in args.profile or PROFILES:
            generated = work / f"{profile}.rs"
            source = (ROOT / "examples/stm32f746-multicast/ied.icd" if profile == "stm32_ied"
                      else ROOT / f"crates/openiec61850-scl/tests/fixtures/server/caller_{profile}.icd")
            run("cargo", "run", "--locked", "-p", "openiec61850-server", "--example",
                "caller_ied_codegen", "--",
                str(source), "icd", "2.0", "F746" if profile == "stm32_ied" else "I", "A", str(generated))
            env = dict(os.environ, OPENIEC61850_STARTUP_SOURCE=str(generated))
            if args.peer:
                if profile != "stm32_ied" or args.arm:
                    parser.error("--peer requires --profile stm32_ied without --arm")
                env["OPENIEC61850_STM32_SERVICES_PEER"] = str(args.peer.resolve(strict=True))
            for arm in (False, True) if args.arm else (False,):
                deps = build / ("thumbv7em-none-eabihf/debug/deps" if arm else "debug/deps")
                output = work / (f"{profile}.rlib" if arm else f"{profile}.exe")
                command = ["rustc", "--edition=2024", "-D", "warnings", "--crate-name",
                           f"caller_{profile}", "--cfg", f"caller_{profile}",
                           str(ROOT / ("tests/embedded/stm32_ied.rs" if profile == "stm32_ied"
                                       else "tests/embedded/startup.rs")),
                           "--extern", f"openiec61850_mms={artifacts[arm]['openiec61850_mms']}",
                           "-L", f"dependency={deps}", "-o", str(output)]
                if profile == "startup":
                    command += ["--cfg", "caller_producers", "--cfg", "caller_setting_groups"]
                    if args.network:
                        command += ["--cfg", "caller_network"]
                if (profile == "startup" and args.network) or profile == "stm32_ied":
                    if args.peer:
                        command += ["--cfg", "caller_external_peer"]
                    for crate in ("openiec61850_platform", "openiec61850_acse", "openiec61850_ber",
                                  "openiec61850_osi", "openiec61850_presentation"):
                        command += ["--extern", f"{crate}={artifacts[arm][crate]}"]
                if arm:
                    command += ["--target", "thumbv7em-none-eabihf", "--crate-type", "lib",
                                "--cfg", "caller_arm"]
                run(*command, env=env)
                if not arm:
                    run(str(output), env=env)
            print(f"PASS caller startup {profile}", flush=True)


if __name__ == "__main__":
    main()
