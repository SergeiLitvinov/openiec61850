"""Require sustained mixed MMS load throughout a measured bidirectional SV/GOOSE run."""
import argparse
from collections import deque
import ipaddress
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="explicit Npcap device")
    parser.add_argument("address", type=ipaddress.IPv4Address, help="explicit isolated-lab board IPv4")
    parser.add_argument("--seconds", type=int, choices=range(5, 41), default=20)
    parser.add_argument("--sv-asdus", type=int, choices=range(1, 9), default=1)
    parser.add_argument("--sv-sample-rate", type=int, default=100)
    parser.add_argument("--max-device-jitter-us", type=int, help="verify DMA admission intervals with DWT")
    parser.add_argument("--read-only", action="store_true", help="use Read and directory services on the basic SRAM IED")
    args = parser.parse_args()
    if args.address.is_unspecified or args.address.is_multicast or args.address.is_loopback:
        parser.error("Expected a unicast lab device address")
    if not args.sv_asdus <= args.sv_sample_rate <= 65535:
        parser.error("SV sample rate must fit the wire field and cover the ASDU count")
    if args.max_device_jitter_us is not None and args.max_device_jitter_us <= 0:
        parser.error("Device timing limit must be positive")
    peer = ROOT / "target/interop/upstream_stm32_ied_client.exe"
    lines, messages, tail = [], queue.Queue(), deque(maxlen=40)
    load_mode = "--read-load-seconds" if args.read_only else "--load-seconds"
    child = subprocess.Popen([str(peer), str(args.address), load_mode, str(args.seconds + 8)],
                             cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace")

    def read():
        for line in child.stdout:
            tail.append(line)
            if any(marker in line for marker in ("MMS-LOAD", "STM32-IED", "FAILED", "READ failed", "WRITE failed", "READONLY failed")):
                lines.append(line)
            if line.startswith("MMS-LOAD START"):
                messages.put(line)
        messages.put(None)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        while True:
            line = messages.get(timeout=10)
            if line is None:
                raise RuntimeError("MMS load exited before readiness: " + "".join(tail)[-3000:])
            if line.startswith("MMS-LOAD START"):
                break
        command = [sys.executable, str(ROOT / "examples/stm32f746-multicast/check-link.py"),
                   args.device, "--seconds", str(args.seconds), "--sv-asdus", str(args.sv_asdus),
                   "--sv-sample-rate", str(args.sv_sample_rate)]
        if args.max_device_jitter_us is not None:
            command.extend(("--device-timing", "--max-device-jitter-us", str(args.max_device_jitter_us)))
        result = subprocess.run(command, cwd=ROOT,
                                capture_output=True, text=True, errors="replace", timeout=args.seconds + 12)
        if child.poll() is not None:
            raise RuntimeError("MMS load did not cover the complete raw Ethernet measurement")
        print(result.stdout, flush=True)
        if result.returncode:
            raise RuntimeError(result.stderr[-3000:])
        timing = re.search(r"SV-TIMING samples=(\d+) span_ns=(\d+) rate_hz=([\d.]+).*max=(\d+)", result.stdout)
        expected_frames = args.sv_sample_rate / args.sv_asdus
        if not timing or abs(float(timing[3]) - expected_frames) > expected_frames * 0.005:
            raise RuntimeError(f"SV did not maintain {expected_frames:g} frames/s within 0.5%")
        # Counter continuity and backend timestamps are checked by the original raw peer.
        # The MCU's independent deadline accounting must also show no skipped periods.
        raw = (ROOT / "target/stm32f746-rtt.log").read_text(errors="replace")
        counters = re.findall(r"SV_TIMING missed=(\d+) lateness_ms_max=(\d+)\r?\nms=(\d+)", raw)
        before = re.search(r"BOARD BEFORE \((\d+),", result.stdout)
        after = re.search(r"BOARD AFTER\s+\((\d+),", result.stdout)
        if not before or not after:
            raise RuntimeError("Missing original measurement boundaries")
        selected = [int(missed) for missed, _, ms in counters if int(before[1]) <= int(ms) <= int(after[1])]
        if len(selected) < args.seconds - 2 or selected[-1] != selected[0]:
            raise RuntimeError("Missing MCU timing observations or skipped SV periods under MMS load")
        child.wait(timeout=15)
        reader.join(timeout=3)
        output = "".join(lines)
        if reader.is_alive() or child.returncode or "MMS-LOAD requests=" not in output or "PASS" not in output:
            raise RuntimeError("Mixed MMS workload failed: " + output[-3000:])
        if args.read_only:
            directories = re.search(r"directories=(\d+)", output)
            if not directories or int(directories[1]) == 0:
                raise RuntimeError("Read-only load did not exercise directory requests")
        else:
            schemas = re.search(r"schema_reads=(\d+)", output)
            if not schemas or int(schemas[1]) < 7:
                raise RuntimeError("Mixed load did not cover all seven schema profiles")
        print(output[-3000:], flush=True)
        print(f"PASS sustained {'read-only' if args.read_only else 'mixed'} MMS and {args.sv_sample_rate} samples/s SV "
              f"with {args.sv_asdus} ASDU/frame", flush=True)
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        reader.join(timeout=3)
        (ROOT / "target/stm32f746-mms-load.log").write_text("".join(lines)+"\nTAIL\n"+"".join(tail), encoding="utf-8")


if __name__ == "__main__":
    main()
