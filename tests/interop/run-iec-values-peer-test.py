"""Public-API scalar vectors from the pinned peer consumed by a separate native library process."""
from pathlib import Path
import hashlib
import os
import re
import subprocess
import sys
import json
ROOT=Path(__file__).resolve().parents[2]
PIN="664aa00b447292afdf86330745df1b25328aa98f"
FLAGS=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0


def execute(args, *, input_text=None, env=None):
    result=subprocess.run([str(x) for x in args],cwd=ROOT,input=input_text,env=env,capture_output=True,text=True,errors="replace",timeout=240,creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(result.stdout[-10000:]+result.stderr[-10000:])
    return result.stdout


def validate_vectors(text):
    lines=text.splitlines()
    if len(lines)!=8192+5120+1 or lines[-1]!="END 8192 5120":
        raise ValueError("Missing original peer vector totals")
    if any(not re.fullmatch(r"Q [0-9]+ [0-3] [0-9a-f]{10}",line) for line in lines[:8192]):
        raise ValueError("Invalid peer Quality vector")
    if any(not re.fullmatch(r"T (?:[0-9]+ ){8}[0-9a-f]{20}",line) for line in lines[8192:-1]):
        raise ValueError("Invalid peer UTC vector")
    for expected,line in enumerate(lines[:8192]):
        if int(line.split()[1])!=expected:
            raise ValueError("Missing/repeated/out-of-order Quality case")
    seconds=(0,1,0x7fffffff,0x80000000,0xffffffff)
    fractions=(0,1,0x800000,0xffffff)
    for index,line in enumerate(lines[8192:-1]):
        actual=tuple(int(x) for x in line.split()[1:4])
        if actual!=(seconds[index//1024],fractions[(index//256)%4],index%256):
            raise ValueError("Missing/repeated/out-of-order UTC case")


def main():
    source=ROOT/".standards/upstream/libiec61850"
    if execute(["git","-C",source,"rev-parse","HEAD"]).strip()!=PIN or execute(["git","-C",source,"status","--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty peer checkout")
    if sys.platform not in ("win32", "linux"):
        raise RuntimeError("Expected Windows GNU or Linux GNU")
    windows = os.name == "nt"
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    if not (build / "CMakeCache.txt").exists():
        execute(["cmake", "-S", source, "-B", build, "-G",
                 "MinGW Makefiles" if windows else "Unix Makefiles",
                 "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_EXAMPLES=OFF", "-DBUILD_TESTS=OFF"])
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build/"CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Wrong independent comparison build")
    execute(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    execute(["cargo","build","--locked","--offline","-p","openiec61850-ffi","--all-features"])
    destination=ROOT/("target/interop" if windows else "target/interop-linux"); destination.mkdir(parents=True,exist_ok=True)
    extension = ".exe" if windows else ""
    peer = destination / ("upstream_iec_value_vectors" + extension)
    native = destination / ("native_iec_value_consumer" + extension)
    metadata = json.loads(execute(["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"]))
    library = Path(metadata["target_directory"]) / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    flags=["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror"]
    includes=("hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/tls","src/logging")
    execute(flags+["-I"+str(build/"config")]+["-I"+str(source/i) for i in includes]+[ROOT/"tests/interop/upstream_iec_value_vectors.c",build/"src/libiec61850.a",build/"hal/libhal.a",*libs,"-o",peer])
    execute(flags+["-I"+str(ROOT/"crates/openiec61850-ffi/include"),ROOT/"tests/interop/native_iec_value_consumer.c",library,"-o",native])
    for label,path in (("PEER "+PIN,peer),("NATIVE",native),("LIBRARY",library)):
        print(label+" SHA256 "+hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)
    vectors=execute([peer]); validate_vectors(vectors)
    (destination/"iec-value-vectors.txt").write_text(vectors,encoding="ascii")
    env=dict(os.environ,PATH=str(library.parent)+os.pathsep+os.environ.get("PATH",""))
    if not windows:
        env["LD_LIBRARY_PATH"] = str(library.parent)
    output=execute([native],input_text=vectors,env=env)
    if not re.fullmatch(r"NATIVE IEC VALUES PASS quality=8192 utc=5120 peer_ns_differences=[0-9]+\nNATIVE MEASUREMENT POLICY PASS quality=8192 utc=5120 explicit_only=1\n",output):
        raise RuntimeError("Missing native scalar comparison acceptance\n"+output)
    print(output,end="",flush=True)


if __name__=="__main__":
    main()
