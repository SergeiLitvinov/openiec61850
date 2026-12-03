"""Accept caller-owned BRCB history through a separately linked pinned public C API."""
from pathlib import Path
import hashlib
import os
import subprocess
import argparse
import ipaddress
import queue
import socket
import sys
import threading
import time

ROOT=Path(__file__).resolve().parents[2]
PIN="664aa00b447292afdf86330745df1b25328aa98f"

def wait_rtt(connection, pending, marker, timeout):
    deadline=time.monotonic()+timeout
    while True:
        line, separator, rest=pending.partition(b"\n")
        if separator:
            pending=rest
            if line.startswith(marker):
                print(line.decode(errors="replace"), flush=True)
                return pending
            continue
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise RuntimeError(f"Missing RTT marker {marker!r}")
        connection.settimeout(remaining)
        try:
            block=connection.recv(4096)
        except TimeoutError as error:
            raise RuntimeError(f"Missing RTT marker {marker!r}") from error
        if not block:
            raise RuntimeError("RTT disconnected")
        pending+=block
        if len(pending)>8192:
            raise RuntimeError("RTT line exceeds the observation budget")

def phy_outage(peer, address):
    """One report must arrive on the original MMS association before link loss."""
    with socket.create_connection(("127.0.0.1",9090),timeout=5) as rtt:
        pending=wait_rtt(rtt,b"",b"IED TCP ",15)
        with subprocess.Popen([str(peer),str(address),"102","--device-phy-outage"],cwd=ROOT,
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT,text=True,errors="replace") as client:
            ready=queue.Queue(maxsize=1)
            reader=threading.Thread(target=lambda: ready.put(client.stdout.readline()),daemon=True)
            reader.start()
            try:
                try:
                    line=ready.get(timeout=12)
                except queue.Empty as error:
                    raise RuntimeError("BRCB peer did not establish the original association") from error
                if line.strip()!="STM32-BRCB PHY-OUTAGE READY":
                    raise RuntimeError("BRCB peer refused startup: "+line.rstrip())
                print(line,end="",flush=True)
                pending=wait_rtt(rtt,pending,b"PHY lab power down",40)
                pending=wait_rtt(rtt,pending,b"PHY link down",3)
                pending=wait_rtt(rtt,pending,b"PHY restored ",20)
                wait_rtt(rtt,pending,b"PHY lab recovery confirmed",3)
                output,_=client.communicate("R\n",timeout=25)
                if (client.returncode or "STM32-BRCB old association refused after PHY outage" not in output
                        or "STM32-BRCB-OVERFLOW parent/reservation/purge/loss/offline-capture/EntryID/reconnect/replay/release PASS" not in output):
                    raise RuntimeError("Missing BRCB recovery evidence\n"+output[-4000:])
                print(output,end="",flush=True)
            finally:
                if client.poll() is None:
                    client.kill()
                    client.wait(timeout=5)
                reader.join(timeout=2)

def run(command,env=None):
    result=subprocess.run([str(x) for x in command],cwd=ROOT,env=env,capture_output=True,text=True,errors="replace",timeout=180)
    if result.returncode:
        raise RuntimeError(result.stdout[-14000:]+result.stderr[-14000:])
    return result.stdout

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device",type=ipaddress.IPv4Address,help="explicit isolated-lab hardware address")
    parser.add_argument("--phy-outage",action="store_true",help="observe timed PHY outage on freshly booted lab firmware via RTT")
    parser.add_argument("--build-only",action="store_true",help="build and fingerprint the pinned C peer")
    args=parser.parse_args()
    if sys.platform not in ("win32","linux"):
        parser.error("The pinned BRCB peer harness requires Windows GNU or Linux")
    windows=sys.platform=="win32"
    if args.device and (args.device.is_unspecified or args.device.is_multicast or args.device.is_loopback):
        parser.error("Expected a unicast lab device address")
    if args.phy_outage and not args.device:
        parser.error("--phy-outage requires --device")
    if args.build_only and args.device:
        parser.error("--build-only does not run device profiles")
    source=ROOT/".standards/upstream/libiec61850"
    if run(["git","-C",source,"rev-parse","HEAD"]).strip()!=PIN or run(["git","-C",source,"status","--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty independent comparison source")
    build=ROOT/("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build/"CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong independent build identity")
    run(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    peer=ROOT/"target/interop"/("upstream_brcb_history_client.exe" if windows else "upstream_brcb_history_client")
    peer.parent.mkdir(parents=True,exist_ok=True)
    platform_libs=["-lws2_32","-lwinmm"] if windows else ["-pthread","-lpcap"]
    includes=("hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/tls","src/logging")
    run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(build/"config")]
        +["-I"+str(source/item) for item in includes]
        +[ROOT/"tests/interop/upstream_brcb_history_client.c",build/"src/libiec61850.a",build/"hal/libhal.a"]
        +platform_libs+["-o",peer])
    print("PEER",PIN,"SHA256",hashlib.sha256(peer.read_bytes()).hexdigest(),flush=True)
    if args.build_only:
        return
    if args.device:
        if args.phy_outage:
            phy_outage(peer,args.device)
            return
        output=run([peer,str(args.device),"102","--device"])
        if "STM32-BRCB parent/reservation/purge/loss/offline-capture/EntryID/reconnect/replay/release PASS" not in output:
            raise RuntimeError("Missing physical BRCB acceptance\n"+output)
        print(output,flush=True)
        return
    output=run(["cargo","test","--locked","-p","openiec61850-mms","--all-features","--test","caller_brcb_history",
                "pinned_upstream_brcb_history_client","--","--ignored","--nocapture"],dict(os.environ,OPENIEC61850_BRCB_HISTORY_CLIENT=str(peer)))
    for profile in ("BRCB-HISTORY", "BRCB-SEGMENTED", "BRCB-INTERRUPTED"):
        if profile+" parent/reservation/purge/loss/offline-capture/EntryID/reconnect/replay/release PASS" not in output:
            raise RuntimeError("Missing independent BRCB acceptance "+profile+"\n"+output)
    print(output,flush=True)

if __name__=="__main__":
    main()
