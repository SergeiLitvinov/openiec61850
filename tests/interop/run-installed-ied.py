"""Exercise a relocated GNU SDK over MMS using its installed CMake targets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from upstream_server import build_server

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MULTICAST = ("multicast_schema_client", "multicast_group_client", "scl_physical", "scl_physical_paths")
CMAKE = """
cmake_minimum_required(VERSION 3.20)
project(InstalledIED LANGUAGES C)
find_package(OpenIEC61850 CONFIG REQUIRED PATHS "${SDK}/lib/cmake/OpenIEC61850" NO_DEFAULT_PATH)
add_executable(native_status_server "${SRC}/native_status_server.c")
add_executable(native_scl_role_server "${SRC}/native_scl_role_server.c")
add_library(adapter SHARED "${SRC}/native_status_server.c")
set_target_properties(adapter PROPERTIES PREFIX "")
if(TEST_CLIENTS)
  foreach(t ${MULTICAST})
    add_executable(${t} "${SRC}/native_${t}.c")
    list(APPEND clients ${t})
  endforeach()
  foreach(service file lcb)
    foreach(owner caller managed)
      set(t ${service}_${owner})
      list(APPEND clients ${t})
      add_executable(${t} "${SRC}/native_${service}_client.c")
      if(WIN32)
        target_link_libraries(${t} PRIVATE ws2_32)
      endif()
    endforeach()
    target_compile_definitions(${service}_managed PRIVATE OPENIEC_MANAGED_CLIENT)
  endforeach()
endif()
foreach(t native_status_server native_scl_role_server adapter ${clients})
  target_compile_options(${t} PRIVATE -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG)
  target_link_libraries(${t} PRIVATE OpenIEC61850::OpenIEC61850)
endforeach()
"""


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def check(work, prefix, upstream_only=False):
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
    if upstream_only:
        for source in (ROOT / "crates/openiec61850-ffi/include/openiec61850.h",
                       ROOT / "drivers/include/openiec61850_driver.h"):
            installed = sdk / "include" / source.name
            if installed.read_bytes().replace(b"\r\n", b"\n") != source.read_bytes().replace(b"\r\n", b"\n"):
                raise ValueError(f"Packaged header differs from checkout: {source.name}")
        exports = ("--pe-objdump", "objdump") if windows else ("--elf-nm", "nm")
        run(sys.executable, ROOT / "tools/check-hosted-ffi.py",
            sdk / "include/openiec61850.h", dynamic, "--cc", "gcc", "--cxx", "g++",
            "--check-baseline", "--check-guide", "--gnu-x64-sdk-nm", "nm", *exports)
    for artifact in (dynamic, sdk / "lib/libopeniec61850_ffi.a", sdk / "include/openiec61850.h"):
        print(artifact.name, hashlib.sha256(artifact.read_bytes()).hexdigest(), flush=True)
    (work / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    suite = runpy.run_path(str(HERE / "run-status-peer-test.py"))["main"]
    owners = ("caller", "managed") if upstream_only else ()
    if owners:
        files = runpy.run_path(str(HERE / "run-native-files-peer-test.py"))
        logs = runpy.run_path(str(HERE / "run-lcb-peer-test.py"))
        streams = runpy.run_path(str(HERE / "run-multicast-schema-peer-test.py"))
        if windows:
            os.environ["PATH"] = str(dynamic.parent) + os.pathsep + os.environ["PATH"]
    for mode in ("shared", "static"):
        build = work / mode
        run("cmake", "-S", work, "-B", build, "-G", "Ninja", "-DCMAKE_C_COMPILER=gcc",
            f"-DSDK={sdk.as_posix()}", f"-DSRC={HERE.as_posix()}",
            f"-DTEST_CLIENTS={'ON' if owners else 'OFF'}",
            f"-DMULTICAST={';'.join(MULTICAST)}",
            f"-DOPENIEC61850_STATIC={'ON' if mode == 'static' else 'OFF'}")
        run("cmake", "--build", build)
        for binary in ("native_status_server" + exe, "native_scl_role_server" + exe,
                       *(f"{service}_{owner}{exe}" for service in ("file", "lcb") for owner in owners),
                       *(t + exe for t in MULTICAST if owners),
                       "adapter.dll" if windows else "adapter.so"):
            imports = subprocess.check_output(["objdump", "-p", build / binary], text=True)
            dependencies = [line.split()[-1].lower() for line in imports.splitlines()
                            if "DLL Name:" in line or "NEEDED" in line]
            if not dependencies or (dynamic.name in dependencies) != (mode == "shared"):
                raise RuntimeError(f"Wrong {mode} linkage for {binary}: {dependencies}")
        profiles = ("", "--scl-role") if upstream_only else (
            "--independent-status", "--independent-role", "--paired-files", "--paired-tls")
        for profile in profiles:
            suite([profile] if profile else [], installed=(sdk, build),
                  peer_build=work / "peer" if upstream_only else None)
            print("INSTALLED PASS", mode, profile or "status", flush=True)
        if owners and mode == "shared":
            upstream = ROOT / ".standards/upstream/libiec61850"
            peer = build_server("upstream_native_files_server", upstream, work / "peer", work, packaged=True)
            log_peer = build_server("upstream_lcb_server", upstream, work / "peer", work, packaged=True)
            schema_peer = build_server("upstream_multicast_schema_server", upstream, work / "peer",
                                       work, packaged=True)
        if owners:
            single, group, mapping, paths = (build / (t + exe) for t in MULTICAST)
            env = os.environ.copy()
            if not windows:
                env["LD_LIBRARY_PATH"] = str(dynamic.parent)
            for result in streams["check_mapping"](mapping, paths, env):
                print(result, end="", flush=True)
            with streams["Peer"](schema_peer) as normal, streams["Peer"](schema_peer, "changed") as changed:
                results = streams["check_streams"](single, group, normal, changed, env)
            print(normal.acceptance(), changed.acceptance(), sep="\n", flush=True)
            print(results[0] + results[1], end="", flush=True)
            print("INSTALLED PASS", mode, "GOOSE/SV", *results[2], flush=True)
        for owner in owners:
            for scenario, size in files["PROFILES"]:
                print("FILE", mode, owner, scenario, size, flush=True)
                files["run"](peer, build / ("file_" + owner + exe), owner, scenario, size)
            print("INSTALLED PASS", mode, owner, len(files["PROFILES"]), "file profiles", flush=True)
            binding = "native" if owner == "caller" else "native-owned"
            for scenario in logs["TYPED_MODES"]:
                logs["run"](log_peer, scenario, binding, build / ("lcb_" + owner + exe),
                            library_dir=dynamic.parent)
            print("INSTALLED PASS", mode, owner, len(logs["TYPED_MODES"]), "LCB profiles", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", nargs="?", type=Path, help="extracted SDK; omit to build and install locally")
    parser.add_argument("--upstream-archive", type=Path, help="test a trusted SDK archive against a fresh upstream build")
    parser.add_argument("--inventory", type=Path, help="recheck native imports and archive objects before execution")
    args = parser.parse_args()
    if args.prefix and args.upstream_archive:
        parser.error("choose an archive or a prefix")
    if args.inventory and not args.upstream_archive:
        parser.error("--inventory requires --upstream-archive")
    with tempfile.TemporaryDirectory(prefix="installed-ied-") as tmp:
        if args.upstream_archive:
            unpacked = Path(tmp) / "archive"
            shutil.unpack_archive(args.upstream_archive, unpacked)
            prefix, = unpacked.iterdir()
            if args.inventory:
                inventory = json.loads(args.inventory.read_bytes())
                inspect = runpy.run_path(str(ROOT / "tools/audit-native-sdk.py"))["inspect_native"]
                _, _, imports, _, objects, capture, findings = inspect(prefix, inventory["target"])
                if (imports != inventory["direct_runtime"] or sorted(objects) != inventory["archive_object_crates"]
                        or capture != inventory["static_capture_references"]
                        or findings or inventory["link_metadata_findings"]):
                    raise ValueError("packaged native dependencies differ from audited inventory")
                print("Native inventory matched", len(imports), "imports and", len(objects), "crates", flush=True)
            check(Path(tmp), prefix, upstream_only=True)
        else:
            check(Path(tmp), args.prefix)
