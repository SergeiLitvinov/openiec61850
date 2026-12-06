"""Convert a raw STM32 GOOSE-RX or SV-RX RTT channel dump to nanosecond Ethernet PCAP."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import struct


def export(raw, pcap):
    pcap.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 1522, 1))
    status = previous = status_ticks = None
    status_kind = None
    timestamp_sources = set()
    missing = increment = 0
    count = at_status = sequence = 0
    delay_count = delay_total = delay_max = 0
    delay_min = None
    issues = set()
    sv = None
    markers = 0
    while kind := raw.read(4):
        is_sv = kind in (b"SVX3", b"SVS4")
        if sv is not None and is_sv != sv:
            issues.add("mixed or invalid capture profiles")
            break
        sv = is_sv
        if sv:
            kind = b"GRX3" if kind == b"SVX3" else b"GRS4"
        if kind in (b"GRS3", b"GRS4"):
            size = 52 if kind == b"GRS4" else 44
            payload = raw.read(size)
            if len(payload) != size:
                issues.add("truncated board status")
                break
            *current, ticks = struct.unpack_from("<9IQ", payload)
            if status_kind is not None and kind != status_kind:
                issues.add("timestamp source changed during capture")
            status_kind = kind
            timestamp_sources.add("MAC" if kind == b"GRS4" else "DWT")
            if kind == b"GRS4":
                next_missing, next_increment = struct.unpack_from("<2I", payload, 44)
                if next_missing < missing or (increment and increment != next_increment):
                    issues.add("hardware timestamp counters changed unexpectedly")
                missing, increment = next_missing, next_increment
            if status is not None and (
                ticks <= status_ticks or current[0] != status[0]
                or any(a < b for a, b in zip(current[1:], status[1:]))
            ):
                issues.add("board counter or clock reset")
            if not current[4] <= current[3] <= current[1]:
                issues.add("invalid board status")
            if kind == b"GRS4" and missing > current[4]:
                issues.add("invalid hardware timestamp status")
            if current[3] < sequence or current[3] - current[4] != count:
                issues.add("capture is not bounded by the board counters")
            status = current
            status_ticks = ticks
            at_status = count
        elif kind in (b"GRX2", b"GRX3"):
            header_size = 20 if kind == b"GRX3" else 16
            header = raw.read(header_size)
            if len(header) != header_size:
                issues.add("truncated frame header")
                break
            length, ns, current_sequence = struct.unpack_from("<IQI", header)
            seconds, fraction = divmod(ns, 1_000_000_000)
            if not 14 <= length <= 1522 or seconds > 0xFFFFFFFF:
                issues.add("invalid frame length or timestamp")
                break
            frame = raw.read(length)
            if len(frame) != length:
                issues.add("invalid or truncated frame record")
                break
            if sv:
                offset = 12
                while frame[offset:offset+2] in (bytes.fromhex("8100"), bytes.fromhex("88a8")):
                    offset += 4
                ether = frame[offset:offset+2]
                if ether == bytes.fromhex("88b5"):
                    markers += 1
                elif ether != bytes.fromhex("88ba"):
                    issues.add("unexpected EtherType in SV capture")
                    break
            timestamp_sources.add("MAC" if kind == b"GRX3" else "DWT")
            if kind == b"GRX3":
                delay, = struct.unpack_from("<I", header, 16)
                if delay == 0xFFFFFFFF:
                    issues.add("invalid MAC-to-DMA dequeue delay")
                else:
                    delay_count += 1
                    delay_total += delay
                    delay_max = max(delay_max, delay)
                    delay_min = delay if delay_min is None else min(delay_min, delay)
            if previous is not None and ns <= previous:
                issues.add("non-increasing RX timestamps")
            previous = ns
            if current_sequence != sequence + 1:
                issues.add("missing or reordered GOOSE frame record")
            sequence = current_sequence
            pcap.write(struct.pack("<IIII", seconds, fraction, length, length))
            pcap.write(frame)
            count += 1
        else:
            issues.add("invalid or truncated RTT record")
            break
    result = {"frames_in_pcap": count}
    if delay_count:
        result["mac_to_dequeue_delay_ns"] = {
            "samples": delay_count, "min": delay_min,
            "mean": delay_total / delay_count, "max": delay_max,
        }
    if status is None:
        issues.add("no board status")
    else:
        hz, rx, errors, goose, dropped, discontinuity, missed, fifo_or_runt, overflow = status
        hardware = status_kind == b"GRS4"
        export_drops = dropped - missing if hardware and missing <= dropped else (
            None if hardware else dropped
        )
        result.update(clock_hz=hz, step_ns=1e9 / hz if hz else None,
                      rx_frames=rx, rx_errors=errors, goose_frames=goose,
                      unexported_goose_frames=dropped, export_drops=export_drops,
                      dma_missed=missed, dma_fifo_or_runt=fifo_or_runt,
                      dma_counter_overflow=overflow, last_status_uptime_ms=status_ticks)
        if errors or discontinuity:
            issues.add("board reported RX errors or clock discontinuity")
        if export_drops:
            issues.add("board reported export drops")
        if missed or fifo_or_runt or overflow:
            issues.add("board reported DMA losses or hardware counter overflow")
        if not hz or not dropped <= goose <= rx:
            issues.add("invalid board status")
        if at_status != count or count != goose - dropped:
            issues.add("capture is not bounded by the board counters")
        if hardware:
            result.update(clock_source="HSE25 / Ethernet MAC RX descriptor",
                          step_ns=increment * 1e9 / (1 << 31),
                          missing_timestamps=missing)
            if not increment or missing > dropped:
                issues.add("invalid hardware timestamp status")
            if missing:
                issues.add("GOOSE frames missing hardware timestamps")
    if not count:
        issues.add("no GOOSE frames")
    if len(timestamp_sources) > 1:
        issues.add("frame and status records do not identify a single timestamp source")
        result["clock_source"] = None
    if sv:
        if status is not None:
            result["selected_frames"] = result.pop("goose_frames")
            result["unexported_selected_frames"] = result.pop("unexported_goose_frames")
        result.update(sv_frames=count-markers, marker_frames=markers)
        issues = {s.replace("GOOSE", "SV/marker") for s in issues}
        if count == markers:
            issues.add("no SV frames")
    return result, issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rtt", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("summary", type=Path)
    parser.add_argument("--clock-error-ppm", type=float)
    args = parser.parse_args()
    error = args.clock_error_ppm
    if error is not None and (not math.isfinite(error) or error < 0):
        parser.error("--clock-error-ppm must be finite and non-negative")
    if len({path.resolve() for path in (args.rtt, args.image, args.pcap, args.summary)}) != 4:
        parser.error("inputs and outputs must use distinct paths")
    with args.image.open("rb") as image:
        image_hash = hashlib.file_digest(image, "sha256").hexdigest()
    with args.rtt.open("rb") as raw, args.pcap.open("xb") as pcap:
        recording_hash = hashlib.file_digest(raw, "sha256").hexdigest()
        raw.seek(0)
        result, issues = export(raw, pcap)
    if error is None:
        issues.add("clock error unmeasured")
    with args.pcap.open("rb") as pcap:
        pcap_hash = hashlib.file_digest(pcap, "sha256").hexdigest()
    result.setdefault("clock_source", "HSE25 / Cortex-M DWT at DMA dequeue" if "clock_hz" in result else None)
    result.update(image_sha256=image_hash, rtt_sha256=recording_hash,
                  pcap_sha256=pcap_hash,
                  clock_error_ppm=error,
                  complete=not issues, issues=sorted(issues))
    with args.summary.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
