"""Run a finite, explicitly addressed MCU test with the independent pinned C peer."""
from pathlib import Path
import argparse
import hashlib
import ipaddress
import subprocess

ROOT=Path(__file__).resolve().parents[2]
PIN="664aa00b447292afdf86330745df1b25328aa98f"


def run(command):
    result=subprocess.run([str(x) for x in command],cwd=ROOT,capture_output=True,text=True,
                          errors="replace",timeout=90)
    if result.returncode:
        raise RuntimeError(result.stdout[-6000:]+result.stderr[-6000:])
    return result.stdout


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address",type=ipaddress.IPv4Address,help="Explicit isolated-lab board address")
    parser.add_argument("--bench",action="store_true",help="measure 128 serial reads, including host/network scheduling")
    parser.add_argument("--schema-bench",action="store_true",help="measure seven retained/composed schema profiles using the independent public API")
    parser.add_argument("--build-only",action="store_true",help="validate the pin and compile the peer without connecting")
    args=parser.parse_args()
    if args.bench and args.schema_bench:
        parser.error("Select one benchmark profile")
    if args.address.is_unspecified or args.address.is_multicast or args.address.is_loopback:
        parser.error("Expected a unicast board address")
    source=ROOT/".standards/upstream/libiec61850"
    if run(["git","-C",source,"rev-parse","HEAD"]).strip()!=PIN:
        raise RuntimeError("Unexpected upstream revision")
    if run(["git","-C",source,"status","--porcelain"]).strip():
        raise RuntimeError("Comparison checkout must remain clean")
    build=ROOT/"target/upstream-peer-build"
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build/"CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong comparison build identity")
    run(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    destination=ROOT/"target/interop/upstream_stm32_ied_client.exe"
    includes=("hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/tls","src/logging")
    run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(build/"config")]
        +["-I"+str(source/item) for item in includes]
        +[ROOT/"tests/interop/upstream_stm32_ied_client.c",build/"src/libiec61850.a",build/"hal/libhal.a",
          "-lws2_32","-lwinmm","-o",destination])
    print(f"PEER {PIN} SHA256 {hashlib.sha256(destination.read_bytes()).hexdigest()}",flush=True)
    if args.build_only:
        return
    output=run([destination,str(args.address)]+(["--schema-bench"] if args.schema_bench else ["--bench"] if args.bench else []))
    if args.schema_bench and output.count("MMS-SCHEMA item=")!=7:
        raise RuntimeError("Missing independent schema measurements\n"+output)
    if args.bench and "MMS-METRICS reads=128" not in output:
        raise RuntimeError("Missing physical latency measurements\n"+output)
    for cycle in range(2):
        if f"STM32-IED cycle={cycle} discovery/button/read/write/readonly-denial/restore/conclude PASS" not in output:
            raise RuntimeError("Missing successful physical cycle\n"+output)
    print(output,flush=True)


if __name__=="__main__":
    main()
