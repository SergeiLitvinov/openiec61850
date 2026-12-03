"""Native C captured-frame SCL subscriber smoke; our DLL only, Windows GNU."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
def main():
    if sys.platform != "win32":
        raise RuntimeError("This native smoke harness requires Windows GNU")
    output = ROOT / "target/native-scl-multicast"
    output.mkdir(parents=True, exist_ok=True)
    library = ROOT / "target/debug/openiec61850_ffi.dll"
    executable = output / "native_scl_multicast.exe"
    compiler = os.environ.get("CC") or shutil.which("gcc")
    if not compiler:
        raise RuntimeError("Set CC to a Windows GNU C compiler executable, or add gcc to PATH")
    subprocess.run([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
        str(ROOT / "tests/interop/native_scl_multicast.c"), str(library), "-o", str(executable)], check=True)
    env = os.environ.copy()
    env["PATH"] = str(library.parent) + ";" + env["PATH"]
    result = subprocess.run([str(executable)], env=env, capture_output=True, text=True,
        timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode or not all(marker in result.stdout for marker in (
            "PASS 10 native SCL multicast profiles, including 4 fixed mode8",
            "PASS typed SV sample buffers")):
        raise RuntimeError(result.stdout + result.stderr)
    print(result.stdout.strip(), flush=True)
if __name__ == "__main__":
    main()
