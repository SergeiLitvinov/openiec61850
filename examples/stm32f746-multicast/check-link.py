"""Finite on-device GOOSE/SV check; PC capture plus original board RTT counters."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
PATTERN = re.compile(r"ms=(\d+) tx_goose=(\d+) tx_sv=(\d+) rx_goose=(\d+) rx_sv=(\d+) errors=(\d+) tx_retry=(\d+)")
DEVICE_CYCLES = re.compile(r"SV_CYCLES count=(\d+) sum=(\d+) min=(\d+) max=(\d+) within=(\d+) cpu_hz=(\d+)")
DEVICE_MISSED = re.compile(r"SV_TIMING missed=(\d+)")


def capture_timestamp_sources(device):
    if os.name != "nt":
        raise RuntimeError("Timestamp-source inspection currently uses the Windows Npcap backend")
    directory = Path(os.environ["SystemRoot"]) / "System32/Npcap"
    with os.add_dll_directory(str(directory)):
        pcap = ctypes.CDLL(str(directory / "wpcap.dll"))
    pcap.pcap_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    pcap.pcap_create.restype = ctypes.c_void_p
    pcap.pcap_close.argtypes = [ctypes.c_void_p]
    pcap.pcap_close.restype = None
    pcap.pcap_geterr.argtypes = [ctypes.c_void_p]
    pcap.pcap_geterr.restype = ctypes.c_char_p
    pcap.pcap_list_tstamp_types.argtypes = [ctypes.c_void_p,
                                          ctypes.POINTER(ctypes.POINTER(ctypes.c_int))]
    pcap.pcap_list_tstamp_types.restype = ctypes.c_int
    pcap.pcap_free_tstamp_types.argtypes = [ctypes.POINTER(ctypes.c_int)]
    pcap.pcap_free_tstamp_types.restype = None
    pcap.pcap_tstamp_type_val_to_name.argtypes = [ctypes.c_int]
    pcap.pcap_tstamp_type_val_to_name.restype = ctypes.c_char_p
    error = ctypes.create_string_buffer(256)
    handle = pcap.pcap_create(device.encode("ascii"), error)
    if not handle:
        raise RuntimeError(error.value.decode(errors="replace"))
    sources = ctypes.POINTER(ctypes.c_int)()
    try:
        count = pcap.pcap_list_tstamp_types(handle, ctypes.byref(sources))
        if count < 0:
            raise RuntimeError(pcap.pcap_geterr(handle).decode(errors="replace"))
        if count == 0:
            return ["host"]
        return [(pcap.pcap_tstamp_type_val_to_name(source) or str(source).encode()).decode()
                for source in sources[:count]]
    finally:
        if sources:
            pcap.pcap_free_tstamp_types(sources)
        pcap.pcap_close(handle)


def device_timing_snapshot(trace):
    cycles = DEVICE_CYCLES.findall(trace)
    missed = DEVICE_MISSED.findall(trace)
    if not cycles or not missed:
        raise RuntimeError("Missing board SV timing counters")
    return tuple(map(int, cycles[-1])), int(missed[-1])


def verify_device_timing(before, after, sample_hz, asdus, max_jitter_us):
    (old_count, old_sum, _, _, _, old_hz), old_missed = before
    (count, total, minimum, maximum, _, cpu_hz), missed = after
    if cpu_hz != old_hz or cpu_hz <= 0 or count <= old_count or total <= old_sum:
        raise RuntimeError("Board SV timing counters did not advance consistently")
    nominal_us = 1_000_000 * asdus / sample_hz
    mean_us = (total - old_sum) * 1_000_000 / ((count - old_count) * cpu_hz)
    min_us = minimum * 1_000_000 / cpu_hz
    max_us = maximum * 1_000_000 / cpu_hz
    print(f"SV-DWT intervals={count-old_count} nominal_us={nominal_us:.3f} "
          f"mean_us={mean_us:.3f} min_us={min_us:.3f} max_us={max_us:.3f} missed={missed-old_missed}")
    if (missed != old_missed or min_us > max_us or
            max(abs(min_us - nominal_us), abs(max_us - nominal_us)) > max_jitter_us):
        raise RuntimeError("Board SV intervals exceeded the declared DWT timing budget")


def windows_timing_profile(device, run=subprocess.run, require_low_latency=True):
    """Read only: qualify the explicitly selected lab NIC before jitter acceptance."""
    match = re.fullmatch(r"\\Device\\NPF_\{([0-9a-fA-F-]{36})\}", device, re.IGNORECASE)
    if not match:
        raise ValueError("Timing acceptance requires an explicit Npcap interface GUID")
    identity = "{"+str(uuid.UUID(match[1])).upper()+"}"
    # Only a parsed UUID enters this fixed read-only PowerShell query.
    script = ("$ErrorActionPreference='Stop'; "
              "$a=@(Get-NetAdapter | Where-Object {[string]$_.InterfaceGuid -eq '"+identity+"'}); "
              "if($a.Count -ne 1){throw 'Selected capture adapter is absent'}; "
              "$p=Get-NetAdapterAdvancedProperty -Name $a[0].Name -RegistryKeyword '*InterruptModeration'; "
              "$e=Get-NetAdapterAdvancedProperty -Name $a[0].Name -RegistryKeyword '*EEE' -ErrorAction SilentlyContinue | Where-Object {$_.RegistryKeyword -eq '*EEE'}; "
              "$g=Get-NetAdapterAdvancedProperty -Name $a[0].Name -RegistryKeyword 'EnableGreenEthernet' -ErrorAction SilentlyContinue; "
              "@{adapter=$a[0].Name; interface_guid=[string]$a[0].InterfaceGuid; "
              "eee=$(if($e){[int]$e.RegistryValue[0]}else{$null}); "
              "green_ethernet=$(if($g){[int]$g.RegistryValue[0]}else{$null}); "
              "interrupt_moderation=[int]$p.RegistryValue[0]; link_speed=[string]$a[0].LinkSpeed} | ConvertTo-Json -Compress")
    result = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                 capture_output=True, text=True, timeout=15,
                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        raise RuntimeError("Cannot qualify capture adapter: "+result.stderr[-2000:])
    profile = json.loads(result.stdout)
    if uuid.UUID(profile["interface_guid"].strip("{}")) != uuid.UUID(match[1]):
        raise RuntimeError("Capture profile belongs to another interface")
    if type(profile["interrupt_moderation"]) is not int or (require_low_latency and profile["interrupt_moderation"] != 0):
        raise RuntimeError("SV timing requires interrupt moderation disabled on the selected lab NIC; see README capture profile")
    for option in ("eee", "green_ethernet"):
        value = profile.get(option)
        if value is not None and (type(value) is not int or require_low_latency and value != 0):
            raise RuntimeError("SV timing requires "+option+" disabled on the selected lab NIC; see README capture profile")
    return profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="Explicit Npcap/libpcap Ethernet device")
    parser.add_argument("--seconds", type=int, default=30, choices=range(2, 1801))
    parser.add_argument("--peer", type=Path, default=ROOT / "target/debug/examples/stm32_multicast_peer.exe")
    parser.add_argument("--timing-profile", action="store_true", help="qualify Windows lab NIC for strict timing acceptance")
    parser.add_argument("--device-timing", action="store_true", help="retain host clock anomalies; soak must accept MCU DWT timing instead")
    parser.add_argument("--goose-stress", action="store_true", help="require state changes and a byte-identical retry after real TX backpressure")
    parser.add_argument("--strict-sv-rate", action="store_true", help="require a captured SV rate of 100 Hz within 0.1 Hz")
    parser.add_argument("--sv-asdus", type=int, default=1, choices=range(1, 9))
    parser.add_argument("--sv-sample-rate", type=int, default=100)
    parser.add_argument("--max-device-jitter-us", type=int, help="limit board DMA admission interval error")
    parser.add_argument("--list-timestamp-sources", action="store_true",
                        help="list sources for the selected Npcap interface and exit")
    parser.add_argument("--cancel-on-stdin-eof", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.list_timestamp_sources:
        print(json.dumps(capture_timestamp_sources(args.device)))
        return
    if not args.sv_asdus <= args.sv_sample_rate <= 65535:
        parser.error("SV sample rate must fit the wire field and cover the ASDU count")
    if args.max_device_jitter_us is not None and (not args.device_timing or args.max_device_jitter_us <= 0):
        parser.error("--max-device-jitter-us requires --device-timing and a positive limit")
    if args.strict_sv_rate and (args.sv_asdus != 1 or args.sv_sample_rate != 100):
        parser.error("--strict-sv-rate applies to the default 100 Hz single-ASDU stream")
    if args.timing_profile and os.name == "nt":
        print("CAPTURE_PROFILE "+json.dumps(windows_timing_profile(args.device, require_low_latency=not args.device_timing), sort_keys=True), flush=True)
    destination = ROOT / "target"
    chunks = []
    failure = []
    stop = threading.Event()
    connection = socket.create_connection(("127.0.0.1", 9090), timeout=3)
    connection.settimeout(0.25)

    def read_rtt():
        size = 0
        while not stop.is_set():
            try:
                data = connection.recv(4096)
                if not data:
                    failure.append("RTT connection closed during check")
                    return
                size += len(data)
                if size > 4 * 1024 * 1024:
                    failure.append("RTT output exceeded the declared check budget")
                    return
                chunks.append(data)
            except socket.timeout:
                pass
            except OSError as error:
                if not stop.is_set():
                    failure.append(str(error))
                return

    reader = threading.Thread(target=read_rtt, daemon=True)
    reader.start()
    try:
        # Drain historical RTT bytes and obtain an actual pre-transmission board counter sample.
        time.sleep(1.3)
        before = PATTERN.findall(b"".join(chunks).decode("utf-8", errors="replace"))
        if not before:
            raise RuntimeError("No live board counters before host transmission")
        baseline = tuple(map(int, before[-1]))
        if args.device_timing and b"SV_CYCLES " not in b"".join(chunks):
            raise RuntimeError("Device timing requires firmware with original DWT SV telemetry")
        if args.max_device_jitter_us is not None:
            timing_before = device_timing_snapshot(b"".join(chunks).decode("utf-8", errors="replace"))
        print("BOARD READY", baseline, flush=True)
        command = [str(args.peer.resolve()), args.device, str(args.seconds)]
        if args.device_timing:
            command.append("--device-timing")
        if args.goose_stress:
            command.append("--print-goose-state")
        if args.sv_asdus != 1 or args.sv_sample_rate != 100:
            command.extend((f"--asdus={args.sv_asdus}", f"--rate={args.sv_sample_rate}"))
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              creationflags=flags) as peer:
            if args.cancel_on_stdin_eof:
                def stop_peer():
                    os.read(sys.stdin.fileno(), 1)
                    peer.kill()

                threading.Thread(target=stop_peer, daemon=True).start()
            try:
                stdout, stderr = peer.communicate(timeout=args.seconds + 10)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.communicate()
                raise
            result = subprocess.CompletedProcess(command, peer.returncode, stdout, stderr)
        (destination / "stm32f746-peer.log").write_bytes(result.stdout + result.stderr)
        time.sleep(1.3)
        after = PATTERN.findall(b"".join(chunks).decode("utf-8", errors="replace"))
        if not after:
            raise RuntimeError("No board counters after host exchange")
        final = tuple(map(int, after[-1]))
        print(result.stdout.decode("utf-8", errors="replace")[-3000:])
        print("BOARD BEFORE", baseline)
        print("BOARD AFTER ", final)
        if result.returncode:
            raise RuntimeError("Host check failed: " + result.stderr.decode("utf-8", errors="replace"))
        if failure:
            raise RuntimeError("; ".join(failure))
        if final[0] <= baseline[0] or final[1] <= baseline[1] or final[2] <= baseline[2]:
            raise RuntimeError("Original board publication counters did not advance")
        if final[3] <= baseline[3] or final[4] <= baseline[4]:
            raise RuntimeError("Original board did not receive both host streams")
        if final[5] != baseline[5]:
            raise RuntimeError("Original board reported receive/decode errors")
        if args.strict_sv_rate:
            timing = re.search(rb"^SV-TIMING .*\brate_hz=([0-9]+\.[0-9]+)\b", result.stdout, re.MULTILINE)
            if timing is None or not 99.9 <= float(timing[1]) <= 100.1:
                raise RuntimeError("Expected a measured SV rate between 99.9 and 100.1 Hz")
        if args.goose_stress:
            trace = b"".join(chunks)
            if final[6] <= baseline[6] or len(re.findall(rb"GOOSE_DMA_RETRY verified ticket=\d+", trace)) != 1:
                raise RuntimeError("Expected one verified GOOSE retry after DMA backpressure")
            states = re.findall(rb"GOOSE stNum=(\d+) sqNum=(\d+) button=(true|false)", result.stdout)
            changes = 0
            for (previous, _, old_value), (current, sequence, value) in zip(states, states[1:]):
                if current == previous:
                    if value != old_value:
                        raise RuntimeError("GOOSE value changed within one state")
                    continue
                if int(current) != int(previous) + 1 or int(sequence) != 0 or value == old_value:
                    raise RuntimeError("GOOSE state transition has wrong sequence or value")
                changes += 1
            if changes < 2:
                raise RuntimeError("Expected two or more observed GOOSE state transitions")
            print(f"PASS GOOSE DMA stress: state_changes={changes}; byte-identical retry verified on device")
        elif final[6] != baseline[6]:
            raise RuntimeError("Original board reported additional publication retries")
        if args.max_device_jitter_us is not None:
            timing_after = device_timing_snapshot(b"".join(chunks).decode("utf-8", errors="replace"))
            verify_device_timing(timing_before, timing_after, args.sv_sample_rate,
                                 args.sv_asdus, args.max_device_jitter_us)
        print(f"PASS bidirectional on-device GOOSE/SV; synthetic {args.sv_sample_rate} samples/s, "
              f"{args.sv_asdus} ASDU/frame")
    finally:
        stop.set()
        connection.close()
        reader.join(timeout=2)
        (destination / "stm32f746-rtt.log").write_bytes(b"".join(chunks))


if __name__ == "__main__":
    main()
