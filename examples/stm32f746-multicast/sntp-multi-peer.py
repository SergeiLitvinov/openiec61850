"""STM32 physical Ethernet holdover comparison against one host monotonic reference."""
import argparse
from contextlib import ExitStack
import re
import select
import socket
import time

Q = 1 << 32
RESULT = re.compile(rb"SNTP MULTI round=(\d+) (?:no-quorum|selected=(\d+) agreeing=(\d+) offset=(-?\d+) delay=(-?\d+))")


def run(host, board, port, timeout):
    counts = [0, 0, 0]
    origin0 = ns0 = None
    baseline = {}
    pending = b""
    seen = 0
    arrival = {}
    deadline = time.monotonic() + timeout
    with ExitStack() as stack:
        peers = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in counts]
        for slot, peer in enumerate(peers):
            peer.bind((host, port + slot))
        print("Listening for STM32 and RTT", flush=True)
        rtt = None
        while time.monotonic() < deadline:
            if rtt is None:
                try:
                    rtt = stack.enter_context(socket.create_connection(("127.0.0.1", 9090), timeout=.2))
                except OSError:
                    pass
            ready, _, _ = select.select(peers + ([rtt] if rtt else []), [], [], .1)
            for sock in ready:
                if sock is rtt:
                    chunk = rtt.recv(4096)
                    if not chunk:
                        raise RuntimeError("RTT closed")
                    *lines, pending = (pending + chunk).split(b"\n")
                    for line in lines:
                        if b"SNTP LAB sample" in line or b"SNTP LAB timeout" in line:
                            print(line.decode(errors="replace").strip(), flush=True)
                        m = RESULT.fullmatch(line.strip())
                        if not m:
                            continue
                        n = int(m[1])
                        if n != seen or counts != [seen+1]*3:
                            raise RuntimeError(f"Missing board round {seen}, observed {n}, requests {counts}")
                        seen += 1
                        version = 3 + n % 2
                        phase = ["baseline","loss-delay","outage","recovery"][n//2]
                        if n in (4,5):
                            if m[2]:
                                raise RuntimeError("Quorum during total loss")
                            print(f"v{version} {phase} elapsed_s={arrival[n][0]:.3f} free_clock_change_ms={arrival[n][1]:+.3f} no quorum",flush=True)
                        else:
                            if not m[2]:
                                raise RuntimeError(f"Unexpected no-quorum round {n}; arrivals {arrival[n]}")
                            source, agreeing, offset, delay = map(int,m.groups()[1:])
                            if agreeing != (2 if n in (2,3) else 3) or (n in (2,3) and source != 2):
                                raise RuntimeError(f"Unexpected selection {line!r}")
                            phase_ms = offset * 1000 / Q
                            baseline.setdefault(version,phase_ms)
                            print(f"v{version} {phase} elapsed_s={arrival[n][0]:.3f} source={source} agreeing={agreeing} offset_ms={phase_ms:+.3f} change_ms={phase_ms-baseline[version]:+.3f} rtt_ms={delay*1000/Q:.3f}", flush=True)
                        if seen == 8:
                            return
                    continue
                request, addr = sock.recvfrom(128)
                rx = time.monotonic_ns()
                if addr != (board,10124):
                    continue
                slot = peers.index(sock)
                n = counts[slot]
                if len(request)!=48 or n>=8 or request[0]!=((3+n%2)<<3|3):
                    raise RuntimeError(f"Unexpected request slot={slot} round={n}")
                counts[slot] += 1
                origin = int.from_bytes(request[40:48],"big")
                if ns0 is None:
                    origin0, ns0 = origin, rx
                def stamp(ns):
                    return origin0 + (ns-ns0)*Q//1_000_000_000
                if slot == 0:
                    arrival[n] = ((rx-ns0)/1e9,(stamp(rx)-origin)*1000/Q)
                if n in (4,5) or (n in (2,3) and slot==0):
                    continue
                reply = bytearray(48)
                reply[0:2] = bytes([request[0]+1,2])
                reply[8:12] = (256).to_bytes(4,"big")  # common 3.9 ms reference uncertainty
                reply[12:16] = b"LAB0"
                reply[16:24] = reply[32:40] = stamp(rx).to_bytes(8,"big")
                reply[24:32] = request[40:48]
                reply[40:48] = reply[32:40]  # one timestamp at the board clock's millisecond resolution
                if n in (2,3) and slot==1:
                    time.sleep(.080)  # downstream delay after transmit timestamp
                sock.sendto(reply, addr)
    raise TimeoutError(f"completed {seen}/8 rounds; requests per endpoint {counts}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="192.168.77.1")
    parser.add_argument("--board", default="192.168.77.2")
    parser.add_argument("--port", type=int, default=10123)
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()
    run(args.host,args.board,args.port,args.timeout)
