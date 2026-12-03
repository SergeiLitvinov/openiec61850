"""Verify a programmed F746 image, untouched Flash tail and startup after poisoned SRAM."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import time
import re
import socket

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]

def module(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    result=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf",type=Path)
    parser.add_argument("--original-backup",type=Path,required=True)
    parser.add_argument("--readback",type=Path,required=True)
    parser.add_argument("--peer",type=Path,required=True)
    parser.add_argument("--address",required=True)
    parser.add_argument("--cycles",type=int,choices=range(1,6),default=3)
    parser.add_argument("--require-epoch",action="store_true",help="require distinct logged volatile BRCB boot epochs")
    args=parser.parse_args()
    probe_api=module("flash_probe","test-flash.py")
    layout=module("flash_image","inspect-image.py").inspect(args.elf.read_bytes(),"ied-flash")
    original=args.original_backup.read_bytes()
    if len(original)!=0x100000:raise RuntimeError("Expected original full 1 MiB backup")
    boundaries=(0x8000,0x10000,0x18000,0x20000,0x40000,0x80000,0xc0000,0x100000)
    touched=next(end for end in boundaries if end>=layout["flash_image_span"])
    poison=ROOT/"target/stm32f746-sram-poison.bin"
    poison.write_bytes(b"\xa5"*0x50000)
    epochs=[]
    with probe_api.Probe() as probe:
        probe.command("rtt stop")
        probe.command("reset halt")
        probe.command("verify_image "+probe_api.quoted(args.elf))
        if args.readback.exists():
            probe.command("verify_image "+probe_api.quoted(args.readback)+" 0x08000000 bin")
        else:
            probe.command("dump_image "+probe_api.quoted(args.readback)+" 0x08000000 0x100000")
        readback=args.readback.read_bytes()
        if len(readback)!=0x100000 or readback[touched:]!=original[touched:]:
            raise RuntimeError("Unexpected readback size or modified Flash outside touched sectors")
        print("READBACK SHA256",hashlib.sha256(readback).hexdigest(),"touched_sector_span",touched,flush=True)
        for cycle in range(args.cycles):
            probe.command("rtt stop")
            probe.command("reset halt")
            # Only after halting Flash code; the old stack is invalid until the following reset.
            # Both physical DTCM/SRAM regions are fenced to this specific F746 device profile.
            probe.command("load_image "+probe_api.quoted(poison)+" 0x20000000 bin")
            probe.command("reset run")
            reset=time.monotonic()
            probe.command('rtt setup 0x20010000 0x40000 "SEGGER RTT"')
            probe.command("rtt start")
            time.sleep(0.5)
            if args.require_epoch:
                boot=bytearray()
                with socket.create_connection(("127.0.0.1",9090),timeout=3) as rtt:
                    rtt.settimeout(0.25)
                    end=time.monotonic()+3
                    while time.monotonic()<end and not re.search(rb"BRCB volatile epoch=([0-9a-f]{16})",boot):
                        try:boot.extend(rtt.recv(4096))
                        except socket.timeout:pass
                        if len(boot)>16384:raise RuntimeError("Boot log budget exceeded")
                found=re.search(rb"BRCB volatile epoch=([0-9a-f]{16})",boot)
                if not found or found[1] in epochs:raise RuntimeError("Missing or reused BRCB boot epoch")
                epochs.append(found[1])
                with (ROOT/"target/stm32f746-startup-rtt.log").open("ab") as log:log.write(boot)
                print("BOOT BRCB epoch",found[1].decode(),flush=True)
            for attempt in range(10):
                result=subprocess.run([str(args.peer.resolve()),args.address],cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=30)
                with (ROOT/"target/stm32f746-startup-peer.log").open("a",encoding="utf-8") as log:
                    log.write(f"\nRESET CYCLE {cycle} ATTEMPT {attempt}\n"+result.stdout+result.stderr)
                if not result.returncode:break
                # Retry only establishment before any application service ran. A protocol,
                # value, restore or later-cycle failure is a hard acceptance failure.
                if "CONNECT failed" not in result.stderr or "cycle=0 FAILED" not in result.stderr or time.monotonic()-reset>30:break
                print("WAIT Ethernet/MMS establishment",cycle,attempt,flush=True)
                time.sleep(1)
            if result.returncode or result.stdout.count("readonly-denial/restore/conclude PASS")!=2:
                raise RuntimeError("Poisoned-SRAM startup failed: "+result.stdout[-5000:]+result.stderr[-1000:])
            print("PASS Flash poisoned-SRAM reset cycle",cycle,"acceptance_seconds",time.monotonic()-reset,flush=True)
    print("PASS readback/untouched-tail/poisoned-SRAM network startup; physical power removal remains separate",flush=True)
    poison.unlink()

if __name__=="__main__":main()
