"""Execute the no-alloc IP/protected-session consumer and cross-compile for Cortex-M7."""
from pathlib import Path
import argparse
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def run(*args):
    subprocess.run([str(x) for x in args], cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arm", action="store_true")
    args = parser.parse_args()
    build = ROOT / "target/embedded-ip-session"
    with tempfile.TemporaryDirectory(prefix="ip-session-", dir=ROOT / "target") as work:
        for arm in (False, True) if args.arm else (False,):
            command = ["cargo", "build", "--locked", "-p", "openiec61850-mms",
                       "-p", "openiec61850-r-session", "--no-default-features", "--features",
                       "openiec61850-mms/embedded-ip,openiec61850-r-session/rustcrypto", "--target-dir", build]
            if arm:
                command += ["--target", "thumbv7em-none-eabihf"]
            run(*command)
            deps = build / ("thumbv7em-none-eabihf/debug/deps" if arm else "debug/deps")
            output = Path(work) / ("consumer.rlib" if arm else "consumer.exe")
            command = ["rustc", "--edition=2024", "-D", "warnings", "--crate-name", "ip_session",
                       ROOT / "tests/embedded/ip_session.rs", "-L", f"dependency={deps}", "-o", output]
            for crate in ("openiec61850_platform", "openiec61850_r_session"):
                library = max(deps.glob(f"lib{crate}-*.rlib"), key=lambda p: p.stat().st_mtime_ns)
                command += ["--extern", f"{crate}={library}"]
            if arm:
                command += ["--target", "thumbv7em-none-eabihf", "--crate-type", "lib", "--cfg", "caller_arm"]
            run(*command)
            if not arm:
                run(output)
            print("PASS no-alloc IP/session " + ("Cortex-M7 compile" if arm else "host execution"), flush=True)


if __name__ == "__main__":
    main()
