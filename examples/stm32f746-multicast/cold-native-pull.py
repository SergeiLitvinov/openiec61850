"""STM32 cold GROUPKEY-PULL acceptance. One verified backup, two boots, one live KDC."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
HOST = "192.168.77.1"
BOARD = ("192.168.77.2", 12011)


def packet(index, key_record, sequence, apdu):
    spi, _, _, key = struct.unpack(">III32s", key_record)
    payload = struct.pack(">BBHH", 0x81+index, 0, (0x1000, 0x4000)[index], len(apdu)) + apdu
    header = bytes([1, 0x40, 0xa1+index, 0x18, 0x80, 0x12])
    frame = header + struct.pack(">IIHIHIBI", len(payload)+20, sequence, 2, 0, 0, spi, 0, len(payload)) + payload
    return frame + bytes([0x85, 16]) + hmac.digest(key, frame, "sha256")[:16]


def exercise(center, udp, publisher, vectors, provision, benchmark):
    def read(n):
        data = center.stdout.read(n)
        if len(data) != n:
            raise RuntimeError("Independent center closed the commissioning pipe")
        return data
    keys = [read(44) for _ in range(4)][::2]
    spis = tuple(struct.unpack_from(">I", key)[0] for key in keys)
    bundle = read(int.from_bytes(read(2), "big"))
    time_key = os.urandom(32)
    body = struct.pack(">H", 32) + time_key + bundle
    if len(body) > 8192-6:
        raise ValueError("Commissioning slot too large")
    updated = read(int.from_bytes(read(2), "big"))
    provision(b"R5C2" + struct.pack(">H", len(body)) + body)
    udp.sendto(b"", BOARD)
    multicast = ("239.192.77.2", 12001)
    apdus = [(vectors / f"{kind}-0.apdu").read_bytes() for kind in ("goose", "sv")]
    def publish(seq):
        for i,key in enumerate(keys):
            publisher.sendto(packet(i,key,seq,apdus[i]), multicast)
    sequence = 0
    # Reserve a sequence outside the sparse rollover workload for the cold replay.
    final = 0x70000000
    sent_checkpoint = False
    old = new = None
    phases = ("baseline", "rollover", "drain","checkpoint","revoke","cold refusal","successor","replay","fresh") if benchmark else (
        "load","checkpoint","revoke","cold refusal","successor","replay","fresh")
    sent = 0
    for stage in phases:
        deadline = time.monotonic() + (6 * 3600 if stage == "cold refusal" else 150)
        last_status = None
        while time.monotonic() < deadline:
            try:
                data, source = udp.recvfrom(512)
            except TimeoutError:
                udp.sendto(b"", BOARD)
                continue
            if source != BOARD or len(data)!=124 or not hmac.compare_digest(data[92:],hmac.digest(time_key,data[:92],"sha256")):
                continue
            boot=data[4:20]
            if data[:4]==b"REQ1":
                msg=b"RTC1"+boot+struct.pack(">Q",int(time.time()))
                udp.sendto(msg+hmac.digest(time_key,msg,"sha256"),BOARD)
                continue
            if data[:4]!=b"OBS1" or stage=="cold refusal" and boot==old:
                continue
            first,second,a,b,x,y,updates,refusals,generation,last0,last1=struct.unpack_from(">11I",data,20)
            erases, erase_cycles, switch_cycles = struct.unpack_from(">3I", data, 64)
            delivery0, delivery1, timed0, timed1 = struct.unpack_from(">4I", data, 76)
            measuring = stage in ("baseline", "rollover", "drain")
            if measuring and old is not None and boot != old:
                raise RuntimeError("Device restarted during load")
            ready=(first,second)==spis
            status=(boot,ready,updates,refusals,generation)
            if status!=last_status:
                print(stage,boot.hex(),"registered",ready,"updates",updates,"signer refusals",refusals,"bank",generation,"accepted",a,b,flush=True)
                last_status=status
            if old is None: old=boot
            if stage in ("load","checkpoint","revoke") and boot!=old:
                raise RuntimeError("Unexpected reset before power cycle")
            if measuring and ready:
                if sent and (last0, last1) != (sequence, sequence):
                    continue
                if sent:
                    label = "baseline" if stage == "rollover" else "rollover"
                    received = (a - initial[0], b - initial[1])
                    print(f"{label}: sent/group={sent} accepted={received} "
                          f"missing={(sent-received[0], sent-received[1])} "
                          f"generation={generation} erases={erases} "
                          f"max_erase_ms={erase_cycles/216000:.3f} "
                          f"max_switch_ms={switch_cycles/216000:.3f} "
                          f"max_rx_to_commit_ms={(delivery0/1000,delivery1/1000)}", flush=True)
                    if received != (sent,sent) or (timed0,timed1)!=(a,b):
                        raise RuntimeError("Loss or missing hardware timestamp")
                    if max(delivery0, delivery1)>10000:
                        raise RuntimeError("Durable delivery exceeded the 10 ms limit")
                    if label == "baseline" and generation != 1:
                        raise RuntimeError("Baseline loss or unexpected sector switch")
                if stage == "drain":
                    if erases < 2 or not erase_cycles or not switch_cycles:
                        raise RuntimeError("Insufficient measured sector erases")
                    break
                initial = (a,b)
                sent = 250 if stage == "baseline" else 2000
                stride = 1 if stage == "baseline" else 256
                start = time.perf_counter()
                previous = start
                max_gap = 0.
                for i in range(sent):
                    due = start + i / 100
                    time.sleep(max(0., due - time.perf_counter()))
                    current = time.perf_counter()
                    max_gap = max(max_gap, current - previous)
                    previous = current
                    sequence += stride
                    publish(sequence)
                print(f"{stage}: sender_hz={(sent-1)/(previous-start):.2f} "
                      f"max_sender_gap_ms={max_gap*1000:.2f}", flush=True)
                break
            if stage=="load" and ready:
                if min(a,b)>=3500 and generation>=3:
                    print("LOAD",a,b,"journal generation",generation,flush=True)
                    break
                for _ in range(45):
                    sequence += 256 if min(a,b)<1100 or generation<3 else 1
                    if sequence>=final: raise RuntimeError("load sequence exhausted")
                    publish(sequence)
                    time.sleep(.006)
            elif stage=="checkpoint" and ready:
                if (last0,last1)==(final,final) and sent_checkpoint:
                    break
                publish(final)
                sent_checkpoint=True
            elif stage=="revoke":
                if updates==1 and refusals and not (first or second):
                    print("POWER_CYCLE_NOW",flush=True)
                    break
                if not updates: udp.sendto(b"CRL2"+updated,BOARD)
            elif stage=="cold refusal":
                if updates!=1 or first or second or a or b:
                    raise RuntimeError("Updated CRL or closed admission lost on restart")
                if refusals:
                    new=boot
                    center.stdin.write(b"successor\n")
                    center.stdin.flush()
                    break
            elif stage in ("successor","replay","fresh"):
                if boot!=new or updates!=1: raise RuntimeError("Post-restart trust changed")
                if not ready: continue
                if stage=="successor": break
                if stage=="replay":
                    if a or b: raise RuntimeError("Duplicate delivered after bank migration")
                    if x and y: break
                    publish(final)
                elif (a,b)==(1,1) and (last0,last1)==(final+1,final+1):
                    print("PASS successor with same TEKs, replay rejected",x,y,"fresh accepted",a,b,flush=True)
                    break
                else: publish(final+1)
        else: raise TimeoutError("Missing device evidence for "+stage)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("elf", "center", "probe", "vectors", "backup"):
        cli.add_argument("--"+arg, required=True, type=Path)
    cli.add_argument("--erase-benchmark", action="store_true",
                     help="Measure sector switching under continuous 100 Hz traffic per group")
    args = cli.parse_args()
    image = runpy.run_path(str(HERE/"inspect-image.py"))["inspect"](args.elf.read_bytes(), "ied-flash")
    if image["flash_image_span"] > 256*1024:
        raise ValueError("Image overlaps commissioning sector")
    quoted = runpy.run_path(str(HERE/"test-flash.py"))["quoted"]
    def probe(*commands, external=False):
        command = [args.probe, "-s", args.probe.parent.parent/"share/openocd/scripts",
                   *(["-f", "board/stm32f746g-disco.cfg"] if external else
                     ["-f", "interface/stlink.cfg", "-f", "target/stm32f7x.cfg"])]
        for c in ["bindto 127.0.0.1", "gdb port disabled", "tcl_port disabled", "telnet_port disabled",
                  "adapter speed 400", "init", "reset init" if external else "reset halt", *commands, "shutdown"]:
            command.extend(["-c", c])
        proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
        if proc.returncode:
            raise RuntimeError(proc.stderr[-1800:])
        return proc.stderr + proc.stdout
    # Exclusive path and full verification before the first erase.
    with args.backup.open("xb"):
        pass
    nor_backup=args.backup.with_suffix(".qspi.bin")
    nor_changed=False
    backed_up = False
    changed = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as pub, tempfile.TemporaryDirectory() as tmp:
            udp.bind((HOST, 12013))
            udp.settimeout(1)
            pub.bind((HOST, 12101))
            pub.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(HOST))
            center = subprocess.Popen([args.center, "cold-center"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            try:
                def provision(bundle):
                    nonlocal backed_up, changed, nor_changed
                    slot = Path(tmp)/"commission.bin"
                    slot.write_bytes(bundle)
                    info = probe("flash probe 0","flash info 0")
                    if "0x00100000" not in info and "1024 kbytes" not in info.lower():
                        raise RuntimeError("Unexpected flash geometry")
                    backup = quoted(args.backup)
                    probe("dump_image "+backup+" 0x08000000 0x100000", "verify_image "+backup+" 0x08000000 bin")
                    if args.backup.stat().st_size != 1024*1024:
                        raise RuntimeError("Incomplete backup")
                    backed_up = True
                    print("Verified backup", args.backup, hashlib.sha256(args.backup.read_bytes()).hexdigest(), flush=True)
                    with nor_backup.open("xb"):
                        pass
                    ext=quoted(nor_backup)
                    probe("flash probe stm32f7x.qspi","flash read_bank stm32f7x.qspi "+ext+" 0xfe0000 0x20000",
                          "flash verify_bank stm32f7x.qspi "+ext+" 0xfe0000",external=True)
                    if nor_backup.stat().st_size!=0x20000: raise RuntimeError("Incomplete QSPI backup")
                    nor_changed=True
                    probe("flash erase_sector stm32f7x.qspi 254 255",external=True)
                    changed = True
                    probe("flash write_image erase "+quoted(args.elf), "verify_image "+quoted(args.elf),
                          "flash erase_sector 0 7 7", "flash write_image "+quoted(slot)+" 0x080c0000 bin",
                          "verify_image "+quoted(slot)+" 0x080c0000 bin", "reset run")
                    slot.unlink()
                exercise(center, udp, pub, args.vectors, provision, args.erase_benchmark)
                center.stdin.write(b"finish\n")
                center.stdin.flush()
                if center.wait(timeout=5):
                    raise RuntimeError("Independent center failed")
            finally:
                center.kill()
                center.wait()
    finally:
        if nor_changed:
            ext=quoted(nor_backup)
            probe("flash erase_sector stm32f7x.qspi 254 255", "flash write_bank stm32f7x.qspi "+ext+" 0xfe0000",
                  "flash verify_bank stm32f7x.qspi "+ext+" 0xfe0000",external=True)
            print("Original QSPI region restored and verified",flush=True)
        if backed_up and changed:
            backup = quoted(args.backup)
            probe("flash write_image erase "+backup+" 0x08000000 bin", "verify_image "+backup+" 0x08000000 bin", "reset run")
            print("Original Flash restored and verified", flush=True)
        elif not backed_up and args.backup.stat().st_size == 0:
            args.backup.unlink()

if __name__ == "__main__":
    main()
