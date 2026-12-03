"""Independent high-level C client against the actual no-heap device model/services on loopback."""
from pathlib import Path
import subprocess
import sys
import argparse
import ipaddress
import re

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"

def run(arguments):
    result = subprocess.run([str(x) for x in arguments], cwd=ROOT, capture_output=True,
                            text=True, errors="replace", timeout=180)
    if result.returncode:
        raise RuntimeError(result.stdout[-14000:]+result.stderr[-14000:])
    return result.stdout

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device",type=ipaddress.IPv4Address,help="explicit physical lab IED address")
    parser.add_argument("--button", action="store_true",
                        help="clear lab BRCB history and observe a physical press/release")
    args=parser.parse_args()
    if args.device and (args.device.is_unspecified or args.device.is_multicast or args.device.is_loopback):
        parser.error("Expected a unicast device address")
    if args.button and not args.device:
        parser.error("--button requires --device")
    source = ROOT / ".standards/upstream/libiec61850"
    if run(["git","-C",source,"rev-parse","HEAD"]).strip()!=PIN or run(["git","-C",source,"status","--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty independent source")
    windows = sys.platform == "win32"
    build = ROOT / ("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build/"CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong independent build identity")
    run(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    peer = ROOT / "target/interop" / ("upstream_stm32_services_client.exe" if windows else "upstream_stm32_services_client")
    peer.parent.mkdir(parents=True, exist_ok=True)
    includes = ("hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/tls","src/logging")
    run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(build/"config")]
        +["-I"+str(source/item) for item in includes]
        +[ROOT/"tests/interop/upstream_stm32_services_client.c",build/"src/libiec61850.a",
          build/"hal/libhal.a"] + (["-lws2_32","-lwinmm"] if windows else ["-pthread","-lpcap"]) + ["-o",peer])
    if args.device:
        if args.button:
            result = subprocess.run([str(peer), str(args.device), "102", "--hardware-button"],
                                    cwd=ROOT, timeout=60)
            raise SystemExit(result.returncode)
        output=run([peer,str(args.device),"102","--hardware"])
        for marker in ("DEVICE-RCB parent read PASS","DEVICE-CO select/operate/feedback PASS",
                       "DEVICE-SGCB edit/confirm/activate/read PASS","DEVICE-URCB reserve/enable/GI/integrity/sequence PASS",
                       "DEVICE-URCB exact GI count PASS",
                       "DEVICE-BRCB history delivery PASS"):
            if marker not in output:raise RuntimeError("Missing physical result "+marker+"\n"+output)
        if not any(marker in output for marker in ("DEVICE-LCB enable/query/value PASS",
                                                   "DEVICE-LCB full/stopped/retained values PASS")):
            raise RuntimeError("Missing physical LCB result\n"+output)
        print(output,flush=True)
        print("PASS physical device services and orderly release; physical button transitions remain separate",flush=True)
        return
    output = run([sys.executable,ROOT/"tests/embedded/check-startup.py","--profile","stm32_ied","--peer",peer]
                 + ([] if windows else ["--target-dir",ROOT/"target/stm32f746-check-linux"]))
    for marker in ("DEVICE-RCB parent read PASS","DEVICE-CO select/operate/feedback PASS",
                   "DEVICE-SGCB edit/confirm/activate/read PASS",
                   "DEVICE-URCB reserve/enable/GI/change/integrity/sequence PASS",
                   "DEVICE-URCB exact GI count PASS",
                   "DEVICE-LCB enable/query/value PASS",
                   "DEVICE-BRCB history delivery PASS",
                   "DEVICE-BRCB EntryID resume PASS",
                   "PASS BRCB capture while TCP disconnected",
                   "DEVICE-BRCB TCP disconnect resume PASS",
                   "PASS independent device services and orderly release"):
        if marker not in output:
            raise RuntimeError("Missing independent result: "+marker+"\n"+output)
    offline = re.findall(r"^BRCB-OFFLINE-RANGE ([0-9a-f]{16}) ([0-9a-f]{16})$", output, re.MULTILINE)
    replayed = re.findall(r"^BRCB-RESUMED-ID ([0-9a-f]{16})$", output, re.MULTILINE)
    if len(offline) != 1 or not any(offline[0][0] <= entry < offline[0][1] for entry in replayed):
        raise RuntimeError("No replayed EntryID was captured while TCP was disconnected\n"+output)
    print(output,flush=True)

if __name__ == "__main__":
    main()
