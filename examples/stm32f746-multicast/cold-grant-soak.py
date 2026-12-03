"""Isolated STM32 hardware acceptance. Personalize once, run without an attached debugger."""
import argparse
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import time


def personalize(elf, work):
    data = bytearray(elf.read_bytes())
    phoff, = struct.unpack_from("<I", data, 28)
    size, count = struct.unpack_from("<HH", data, 42)
    hits = []
    marker = b"R54:unprovisioned:device-root!!!"
    for i in range(count):
        kind, offset, _, addr, length = struct.unpack_from("<5I", data, phoff+i*size)
        if kind == 1 and 0x08000000 <= addr < 0x08100000:
            hits.extend(offset+m.start() for m in re.finditer(re.escape(marker), data[offset:offset+length]))
    if len(hits) != 1:
        raise RuntimeError(f"Expected one Flash personalization slot, found {len(hits)}")
    root = secrets.token_bytes(32)
    with (work/"root").open("xb") as f:
        f.write(root)
    data[hits[0]:hits[0]+32] = root
    with (work/"board.elf").open("xb") as f:
        f.write(data)


def soak(work, binary, peer):
    env = dict(os.environ, OPENIEC_COLD_WORK=str(work))
    children = []
    handles = []

    def launch(name, command):
        f = (work/(name+".log")).open("wb")
        handles.append(f)
        proc = subprocess.Popen(command, stdout=f, stderr=subprocess.STDOUT, env=env)
        children.append(proc)
        return proc

    def worker(name, role):
        return launch(name, [binary, "cold::cold_"+role, "--ignored", "--exact", "--nocapture"])

    def status(name):
        rows = []
        for line in (work/(name+".log")).read_text(errors="replace").splitlines():
            if line.startswith("STATUS ") and re.fullmatch(r"STATUS boot=[0-9a-f]{32}( \w+=\d+){6}", line):
                d = dict(field.split("=") for field in line.split()[1:])
                rows.append({k: v if k=="boot" else int(v) for k,v in d.items()})
        return rows

    center_name = "center1"
    center = worker(center_name, "center")
    origin = time.monotonic()
    try:
        while not status(center_name):
            if center.poll() is not None or time.monotonic()-origin > 40:
                raise RuntimeError("No authenticated device telemetry at boot")
            time.sleep(.2)
        boot = status(center_name)[-1]["boot"]
        publisher = worker("publisher","publisher")
        mms = None
        mms_index = 0
        successes = []
        center_restarted = permission_prompt = False
        cold_since = None
        first = time.monotonic()
        while time.monotonic()-first < 700:
            elapsed = time.monotonic()-first
            if publisher.poll() is not None or center.poll() is not None:
                raise RuntimeError("Unexpected process exit")
            if mms is None or mms.poll() is not None:
                if mms is not None:
                    out=(work/f"mms{mms_index}.log").read_text(errors="replace")
                    if mms.returncode==0 and "MMS-LOAD requests=" in out and " PASS" in out:
                        successes.append(elapsed)
                    elif not permission_prompt or cold_since is not None:
                        raise RuntimeError("MMS load failed outside device power cycle: "+out[-400:])
                mms_index+=1
                mms=launch(f"mms{mms_index}",[peer,"192.168.77.2","--read-load-seconds","10"])
            rows=status(center_name)
            latest=rows[-1] if rows else None
            if elapsed>45 and not center_restarted:
                if not latest or latest["grants"]<5 or latest["accepted"]<4000:
                    raise RuntimeError("Insufficient pre-restart traffic")
                print("PRE_RESTART", latest, flush=True)
                center.kill()
                center.wait()
                time.sleep(3)
                center_name="center2"
                center=worker(center_name,"center")
                center_restarted=True
            elif center_restarted and elapsed>85 and not permission_prompt:
                if not latest or latest["boot"]!=boot or latest["accepted"]<3000 or latest["grants"]<5:
                    raise RuntimeError("Center restart did not resume the original board")
                print("AFTER_CENTER_RESTART",latest,flush=True)
                print("POWER_CYCLE_NOW",flush=True)
                permission_prompt=True
            elif permission_prompt and latest and latest["boot"]!=boot:
                if cold_since is None:
                    cold_since=elapsed
                    print("NEW_BOOT",latest,flush=True)
                if elapsed-cold_since>65:
                    if latest["accepted"]<6000 or latest["invalid"] or latest["grants"]<5 or not any(t>cold_since+10 for t in successes):
                        raise RuntimeError("Cold boot load acceptance failed")
                    print("POST_COLD_LOAD",latest,"MMS_PASS_WINDOWS",len(successes),"SECONDS",round(elapsed),flush=True)
                    return
            time.sleep(.2)
        raise RuntimeError("Physical power-cycle deadline exceeded")
    finally:
        (work/"stop").touch()
        for p in children:
            if p.poll() is None:
                try:
                    p.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for f in handles:
            f.close()


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work",type=Path)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--personalize",type=Path)
    group.add_argument("--run",type=Path)
    parser.add_argument("--peer",type=Path)
    args=parser.parse_args()
    if args.personalize:
        personalize(args.personalize,args.work)
    else:
        if not args.peer:
            parser.error("--peer required for load")
        soak(args.work.resolve(),args.run.resolve(),args.peer.resolve())
