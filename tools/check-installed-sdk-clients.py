"""Build and run independent C and Rust programs against an extracted native SDK."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(prefix):
    windows = os.name == "nt"
    env = os.environ.copy()
    if windows:
        env["PATH"] = str(prefix / "bin") + os.pathsep + env["PATH"]
    else:
        env["DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"] = str(prefix / "lib")
    with tempfile.TemporaryDirectory(prefix="installed-sdk-") as temp:
        work = Path(temp)
        shutil.copy(ROOT / "crates/openiec61850-ffi/tests/scalar_contracts.c", work)
        shutil.copy(ROOT / "tests/interop/installed_sdk_consumer.rs", work)
        (work / "CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.20)
project(ExternalSDK LANGUAGES C)
find_package(OpenIEC61850 CONFIG REQUIRED PATHS "${SDK}/lib/cmake/OpenIEC61850" NO_DEFAULT_PATH)
if(OPENIEC61850_STATIC)
  get_target_property(native OpenIEC61850::OpenIEC61850 INTERFACE_LINK_LIBRARIES)
  file(WRITE "${CMAKE_BINARY_DIR}/native.txt" "${native}")
endif()
add_executable(c_consumer scalar_contracts.c)
target_link_libraries(c_consumer PRIVATE OpenIEC61850::OpenIEC61850)
target_compile_options(c_consumer PRIVATE -UNDEBUG)
""", encoding="utf-8")

        def run(*args):
            subprocess.run(args, cwd=work, env=env, check=True)

        for linkage in ("shared", "static"):
            run("cmake", "-S", ".", "-B", linkage, "-G", "Ninja", "-DCMAKE_C_COMPILER=gcc",
                f"-DSDK={prefix.as_posix()}", f"-DOPENIEC61850_STATIC={'ON' if linkage == 'static' else 'OFF'}")
            run("cmake", "--build", linkage)
            ext = ".exe" if windows else ""
            run(work / linkage / ("c_consumer" + ext))
            if linkage == "static":
                native = (work / linkage / "native.txt").read_text().split(";")
            else:
                native = []
            program = work / linkage / ("rust_consumer" + ext)
            run("rustc", "--edition=2024", "installed_sdk_consumer.rs", "-o", program,
                "-L", f"native={prefix / 'lib'}",
                "-l", f"{'static' if linkage == 'static' else 'dylib'}=openiec61850_ffi",
                *(arg for lib in native for arg in ("-l", f"dylib={lib}")))
            run(program)
            print(f"Passed {linkage} C and Rust SDK consumers", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installed_prefix", type=Path)
    check(parser.parse_args().installed_prefix.resolve(strict=True))
