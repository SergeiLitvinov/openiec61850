"""Bounded physical SV soak with long MMS sessions, TCP faults and BRCB replay/eviction."""
import argparse
from collections import deque
import ipaddress
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]


def peer(command, timeout, required, watch=()):
    """Drain verbose independent peers continuously, retaining only bounded evidence."""
    tail, evidence = deque(maxlen=40), []
    child = subprocess.Popen([str(x) for x in command], cwd=ROOT, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")

    def read():
        for line in child.stdout:
            tail.append(line)
            if any(token in line for token in ("MMS-LOAD", "MMS-IDLE", "STM32-", "failed", "Missing", "accepted")):
                if len(evidence) >= 256:
                    child.kill()
                    return
                evidence.append(line)
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        deadline = time.monotonic() + timeout
        while child.poll() is None:
            for process, log in watch:
                if process.poll() not in (None, 0):
                    raise RuntimeError("Concurrent monitor failed during load; see " + str(log))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                child.wait(timeout=min(remaining, 0.25))
            except subprocess.TimeoutExpired:
                pass
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        reader.join(timeout=3)
        if not reader.is_alive():
            child.stdout.close()
    output = "".join(evidence)
    if child.returncode or reader.is_alive() or any(marker not in output for marker in required):
        raise RuntimeError("Independent peer refused: " + output + "".join(tail))
    print(output, flush=True)
    return output


def tcp_fault(address, payload, reset=False):
    start = time.monotonic()
    with socket.create_connection((str(address), 102), timeout=3) as connection:
        if payload:
            connection.sendall(payload)
        if reset:
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
        else:
            connection.settimeout(13)
            # No TCP shutdown: require the MCU to reclaim a silent or incomplete protocol peer.
            try:
                data = connection.recv(1024)
                if data:
                    raise RuntimeError("Unexpected response to incomplete protocol input")
            except ConnectionResetError:
                pass
    elapsed = time.monotonic() - start
    if not reset and elapsed > 12:
        raise RuntimeError("Protocol timeout did not reclaim its original connection")
    print(f"TCP-FAULT bytes={len(payload)} reset={reset} recovery_seconds={elapsed:.3f} PASS", flush=True)
    return elapsed


def wait_ready(child, path, marker):
    deadline = time.monotonic() + 25
    with path.open(encoding="utf-8", errors="replace") as output:
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError("Monitor exited before readiness; see " + str(path))
            if any(line.startswith(marker) for line in output):
                return
            time.sleep(0.1)
    raise RuntimeError("Monitor did not confirm readiness; see " + str(path))


def verify_observations(output, raw, seconds, require_local_capture=False, require_hardware_timing=False):
    timing = re.search(r"SV-TIMING samples=(\d+) span_ns=(\d+) rate_hz=([\d.]+).*p95=(\d+) max=(\d+)", output)
    if not timing or not 99.5 <= float(timing[3]) <= 100.5:
        raise RuntimeError("Missing stable 100 Hz mean")
    if int(timing[1]) < (seconds-1)*99.5 or int(timing[2]) < (seconds-1)*1_000_000_000:
        raise RuntimeError("SV capture did not span the declared soak window")
    if not require_hardware_timing and (int(timing[4]) > 10_500_000 or int(timing[5]) > 15_000_000):
        raise RuntimeError("SV exceeded the declared soak jitter bound")
    before = re.search(r"BOARD BEFORE \((\d+),", output)
    after = re.search(r"BOARD AFTER\s+\((\d+),", output)
    if not before or not after:
        raise RuntimeError("Missing original board measurement boundaries")
    rows = [(int(ms), int(missed), int(late)) for missed, late, ms in
            re.findall(r"SV_TIMING missed=(\d+) lateness_ms_max=(\d+)\r?\nms=(\d+)", raw)
            if int(before[1]) <= int(ms) <= int(after[1])]
    if len(rows) < seconds * 0.9 or rows[-1][0] - rows[0][0] < (seconds - 3) * 1000:
        raise RuntimeError("Incomplete MCU deadline evidence")
    if any(missed != rows[0][1] for _, missed, _ in rows) or any(not 0 < b[0]-a[0] <= 2100 for a,b in zip(rows, rows[1:])):
        raise RuntimeError("Missed SV deadlines or a telemetry gap")
    hardware_summary = ""
    if require_hardware_timing:
        pattern = (r"SV_CYCLES count=(\d+) sum=(\d+) min=(\d+) max=(\d+) within=(\d+) cpu_hz=(\d+)\r?\n"
                   r"(?:BRCB_CAPTURE[^\n]*\r?\n)?SV_TIMING missed=\d+ lateness_ms_max=\d+\r?\nms=(\d+)")
        cycles = [tuple(map(int, row)) for row in re.findall(pattern, raw)
                  if int(before[1]) <= int(row[6]) <= int(after[1])]
        if len(cycles) < seconds * 0.9 or cycles[-1][6] - cycles[0][6] < (seconds - 3)*1000:
            raise RuntimeError("Missing continuous MCU DWT timing evidence")
        hz = cycles[0][5]
        if hz <= 0 or any(h != hz or not 0 < minimum <= maximum or within > count
                          or maximum*1000 > hz*15 for count, total, minimum, maximum, within, h, ms in cycles):
            raise RuntimeError("MCU DWT timing exceeded the 15 ms bound or has invalid counters")
        if any(b[0] <= a[0] or b[1] <= a[1] or b[4] < a[4] or not 0 < b[6]-a[6] <= 2100
               or b[4]-a[4] > b[0]-a[0] for a,b in zip(cycles, cycles[1:])):
            raise RuntimeError("MCU DWT timing counter reset or observation gap")
        count = cycles[-1][0] - cycles[0][0]
        total = cycles[-1][1] - cycles[0][1]
        within = cycles[-1][4] - cycles[0][4]
        rate = count * hz / total
        if count < (seconds-3)*99.5 or not 99.5 <= rate <= 100.5 or within*100 < count*95:
            raise RuntimeError("MCU DWT timing failed mean, count or 10.5 ms p95 bound")
        hardware_summary = (f"\nSV-ENQUEUE-TIMING source=dwt intervals={count} rate_hz={rate:.3f} "
                            f"p95_le_ns=10500000 max_ns={max(row[3] for row in cycles)*1_000_000_000//hz}")
    if require_local_capture:
        captures = re.findall(r"BRCB_CAPTURE events=(\d+) refusals=(\d+) source_local=true\r?\nSV_TIMING missed=\d+ lateness_ms_max=\d+\r?\nms=(\d+)", raw)
        captures = [(int(ms), int(events), int(refused)) for events, refused, ms in captures
                    if int(before[1]) <= int(ms) <= int(after[1])]
        if len(captures) < seconds * 0.9 or captures[-1][1] - captures[0][1] < seconds - 5:
            raise RuntimeError("Missing continuous local BR capture evidence")
        if any(refused != 0 for _, _, refused in captures) or any(b[1] < a[1] for a, b in zip(captures, captures[1:])):
            raise RuntimeError("Local BR capture refusal or counter reset")
        last_progress = captures[0][0]
        previous = captures[0][1]
        for ms, events, _ in captures[1:]:
            if ms - last_progress > 2100:
                raise RuntimeError("Local BR capture stalled across device service phases")
            if events > previous:
                last_progress = ms
            previous = events
    return timing.group(0) + hardware_summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="explicit isolated-lab Npcap interface")
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("--seconds", type=int, default=600, choices=range(360, 1801))
    parser.add_argument("--routed-host", type=ipaddress.IPv4Address,
                        help="also drive both routed multicast streams from this lab interface address")
    args = parser.parse_args()
    if args.address.is_unspecified or args.address.is_multicast or args.address.is_loopback:
        parser.error("Expected an explicit unicast lab board")
    native = ROOT / "target/interop/upstream_stm32_ied_client.exe"
    brcb = ROOT / "target/interop/upstream_brcb_history_client.exe"
    summary = []
    path = ROOT / "target/stm32f746-recovery-link.log"
    routed_path = ROOT / "target/stm32f746-recovery-routed.log"
    routed = None
    with path.open("w", encoding="utf-8") as log:
        raw = subprocess.Popen([sys.executable, str(Path(__file__).with_name("check-link.py")),
                                args.device, "--seconds", str(args.seconds), "--timing-profile",
                                "--device-timing", "--cancel-on-stdin-eof"], cwd=ROOT,
                               stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
        monitors = [(raw, path)]
        def monitored_peer(*arguments):
            return peer(*arguments, watch=monitors)
        try:
            wait_ready(raw, path, "BOARD READY (")
            started = time.monotonic()
            if args.routed_host is not None:
                with routed_path.open("w", encoding="utf-8") as routed_log:
                    routed = subprocess.Popen([
                        sys.executable, str(Path(__file__).with_name("check-routed.py")),
                        args.device, str(args.routed_host), str(args.address), "--seconds", str(args.seconds + 4),
                    ], cwd=ROOT, stdout=routed_log, stderr=subprocess.STDOUT)
                monitors.append((routed, routed_path))
                wait_ready(routed, routed_path, "ROUTED LOAD READY")
            # One live association substantially exceeds the former 60-second lifetime.
            summary.append(monitored_peer([native, args.address, "--load-seconds", "120"], 140, ["MMS-LOAD requests=", "cycle=1"]))
            summary.append(monitored_peer([native, args.address, "--idle-seconds", "75"], 95, ["MMS-IDLE same-association", "cycle=1"]))
            for payload in (b"", b"\x03\x00", b"\x03\x00\x00\x00"):
                tcp_fault(args.address, payload)
                summary.append(monitored_peer([native, args.address], 15, ["cycle=1"]))
            for _ in range(8):
                tcp_fault(args.address, b"\x03\x00", reset=True)
                time.sleep(0.1)
            summary.append(monitored_peer([native, args.address], 15, ["cycle=1"]))
            for _ in range(5):
                summary.append(monitored_peer([brcb, args.address, "102", "--device"], 20, ["STM32-BRCB parent/"]))
            summary.append(monitored_peer([brcb, args.address, "102", "--device-overflow"], 30, ["STM32-BRCB-OVERFLOW parent/"]))
            remaining = max(10, int(args.seconds - (time.monotonic()-started)) + 6)
            # Each run fits the peer's explicit bound, with the final load spanning the raw tail.
            while remaining > 0:
                duration = min(remaining, 900)
                summary.append(monitored_peer([native, args.address, "--load-seconds", duration], duration+20, ["MMS-LOAD requests=", "cycle=1"]))
                remaining -= duration
            raw.wait(timeout=15)
            if raw.returncode:
                raise RuntimeError(path.read_text(errors="replace")[-4000:])
            if routed is not None:
                routed.wait(timeout=15)
                result = routed_path.read_text(errors="replace")
                if routed.returncode or not re.search(r"^ROUTED LOAD seconds=\d+ pairs=\d+ PASS$", result, re.MULTILINE):
                    raise RuntimeError(result[-4000:])
                print(result, end="", flush=True)
        finally:
            if routed is not None and routed.poll() is None:
                routed.kill()
                routed.wait(timeout=5)
            raw.stdin.close()
            try:
                raw.wait(timeout=5)
            except subprocess.TimeoutExpired:
                raw.kill()
                raw.wait(timeout=5)
    output = path.read_text(errors="replace")
    rtt = (ROOT / "target/stm32f746-rtt.log").read_text(errors="replace")
    print(verify_observations(output, rtt, args.seconds, require_local_capture=True, require_hardware_timing=True), flush=True)
    loads = re.findall(r"MMS-LOAD requests=(\d+).*schema_reads=(\d+)", "".join(summary))
    if len(loads) < 2 or any(int(schemas)<7 for _,schemas in loads):
        raise RuntimeError("Missing mixed-load/schema coverage")
    print(f"SOAK seconds={args.seconds} mixed_requests={sum(int(n) for n,_ in loads)} schema_requests={sum(int(n) for _,n in loads)} TCP_faults=11 BRCB_replays=6 PASS", flush=True)


if __name__ == "__main__":
    main()
