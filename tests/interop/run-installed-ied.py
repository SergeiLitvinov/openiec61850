"""Exercise a relocated GNU SDK over MMS using its installed CMake targets."""
import argparse
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CMAKE = """
cmake_minimum_required(VERSION 3.20)
project(InstalledIED LANGUAGES C)
find_package(OpenIEC61850 CONFIG REQUIRED PATHS "${SDK}/lib/cmake/OpenIEC61850" NO_DEFAULT_PATH)
add_executable(native_status_server "${SRC}/native_status_server.c")
add_executable(native_scl_role_server "${SRC}/native_scl_role_server.c")
add_library(adapter SHARED "${SRC}/native_status_server.c")
set_target_properties(adapter PROPERTIES PREFIX "")
foreach(t native_status_server native_scl_role_server adapter)
  target_compile_options(${t} PRIVATE -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG)
  target_link_libraries(${t} PRIVATE OpenIEC61850::OpenIEC61850)
endforeach()
"""


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def check(work, prefix):
    sdk = work / "relocated"
    if prefix:
        shutil.copytree(prefix, sdk)
    else:
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
        run("cargo", "build", "--locked", "--release", "--all-features", "--lib", "-p", "openiec61850-ffi")
        build = work / "package"
        run("cmake", "-S", ROOT, "-B", build, "-G", "Ninja", "-DCMAKE_C_COMPILER=gcc",
            "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_INSTALL_LIBDIR=lib",
            "-DOPENIEC61850_PREBUILT_PCAP=ON", f"-DOPENIEC61850_PREBUILT_DIR={target / 'release'}")
        run("cmake", "--build", build)
        run("cmake", "--install", build, "--prefix", work / "stage")
        (work / "stage").rename(sdk)
    windows = os.name == "nt"
    exe = ".exe" if windows else ""
    dynamic = sdk / ("bin/openiec61850_ffi.dll" if windows else "lib/libopeniec61850_ffi.so")
    for artifact in (dynamic, sdk / "lib/libopeniec61850_ffi.a", sdk / "include/openiec61850.h"):
        print(artifact.name, hashlib.sha256(artifact.read_bytes()).hexdigest(), flush=True)
    (work / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    suite = runpy.run_path(str(HERE / "run-status-peer-test.py"))["main"]
    for mode in ("shared", "static"):
        build = work / mode
        run("cmake", "-S", work, "-B", build, "-G", "Ninja", "-DCMAKE_C_COMPILER=gcc",
            f"-DSDK={sdk.as_posix()}", f"-DSRC={HERE.as_posix()}",
            f"-DOPENIEC61850_STATIC={'ON' if mode == 'static' else 'OFF'}")
        run("cmake", "--build", build)
        for binary in ("native_status_server" + exe, "native_scl_role_server" + exe,
                       "adapter.dll" if windows else "adapter.so"):
            imports = subprocess.check_output(["objdump", "-p", build / binary], text=True)
            dependencies = [line.split()[-1].lower() for line in imports.splitlines()
                            if "DLL Name:" in line or "NEEDED" in line]
            if not dependencies or (dynamic.name in dependencies) != (mode == "shared"):
                raise RuntimeError(f"Wrong {mode} linkage for {binary}: {dependencies}")
        for profile in ("--independent-status", "--independent-role", "--paired-files", "--paired-tls"):
            suite([profile], installed=(sdk, build))
            print("INSTALLED PASS", mode, profile, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", nargs="?", type=Path, help="extracted SDK; omit to build and install locally")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="installed-ied-") as tmp:
        check(Path(tmp), args.prefix)
