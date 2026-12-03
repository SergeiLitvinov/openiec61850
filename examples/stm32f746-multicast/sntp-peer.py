"""Serve synthetic SNTP v4 replies for the isolated STM32 lab profile."""

import argparse
import re
import select
import socket
import statistics
import time

SECOND_Q32 = 1 << 32
ERA_Q32 = 1 << 64
RECEIVE_SHIFT = SECOND_Q32 // 8
SERVER_ELAPSED = 1


def reply_to(request):
    if len(request) != 48 or request[0] != 0x23 or not any(request[40:48]):
        return None
    origin = request[40:48]
    reply = bytearray(48)
    reply[0:2] = b"\x24\x02"
    reply[12:16] = b"LAB0"
    reply[16:24] = reply[24:32] = origin
    received = int.from_bytes(origin, "big") + RECEIVE_SHIFT
    reply[32:40] = (received % ERA_Q32).to_bytes(8, "big")
    reply[40:48] = ((received + SERVER_ELAPSED) % ERA_Q32).to_bytes(8, "big")
    return reply


SAMPLE = re.compile(rb"SNTP LAB sample origin=([0-9a-f]{16}) stratum=(\d+) offset_q32=(-?\d+) delay_q32=(-?\d+)")


def check_sample(line, origins):
    match = SAMPLE.fullmatch(line.strip())
    if match is None or bytes.fromhex(match[1].decode("ascii")) not in origins:
        return None
    stratum, offset, delay = map(int, match.groups()[1:])
    # T2-T1 is fixed. Restore the local round trip by adding T3-T2.
    # Signed division in the client truncates towards zero.
    round_trip = delay + SERVER_ELAPSED
    twice_offset = 2 * RECEIVE_SHIFT - delay
    expected_offset = twice_offset // 2 if twice_offset >= 0 else -((-twice_offset) // 2)
    if stratum != 2 or not 0 <= round_trip < SECOND_Q32 or offset != expected_offset:
        raise RuntimeError(f"Unexpected board sample: {line!r}")
    return bytes.fromhex(match[1].decode("ascii")), round_trip * 1000 / SECOND_Q32


def verify_board(peer, board, rtt_port, timeout, *, drop_first=False, samples=1):
    deadline = time.monotonic() + timeout
    origins = {}
    delays = {}
    pending = b""
    dropped = None
    timed_out = False
    with socket.create_connection(("127.0.0.1", rtt_port), timeout=min(timeout, 3)) as rtt:
        while (remaining := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select([peer, rtt], [], [], remaining)
            if peer in ready:
                request, source = peer.recvfrom(49)
                received_ns = time.monotonic_ns()
                reply = reply_to(request) if source == (board, 10124) else None
                if reply is not None:
                    origin = request[40:48]
                    if drop_first and dropped is None:
                        dropped = (origin, reply)
                    else:
                        if dropped is not None and not origins:
                            elapsed = (int.from_bytes(origin, "big") -
                                       int.from_bytes(dropped[0], "big")) % ERA_Q32
                            if not 19 * SECOND_Q32 <= elapsed < ERA_Q32 // 2:
                                raise RuntimeError("Unexpected SNTP query interval after timeout")
                            # Deliver the previous answer immediately before the current one.
                            peer.sendto(dropped[1], source)
                        peer.sendto(reply, source)
                        origins.setdefault(origin, received_ns)
            if rtt in ready:
                chunk = rtt.recv(4096)
                if not chunk:
                    raise RuntimeError("RTT closed before the board reported an SNTP sample")
                *lines, pending = (pending + chunk).split(b"\n")
                pending = pending[-512:]
                for line in lines:
                    if dropped is not None:
                        if line.strip() == b"SNTP LAB timeout origin=" + dropped[0].hex().encode():
                            timed_out = True
                        if check_sample(line, {dropped[0]}) is not None:
                            raise RuntimeError("Board accepted the stale SNTP reply")
                    sample = check_sample(line, origins)
                    if sample is not None:
                        if drop_first and not timed_out:
                            raise RuntimeError("Board did not report the dropped query's timeout")
                        origin, delay_ms = sample
                        if origin in delays:
                            raise RuntimeError("Board published multiple samples for one SNTP query")
                        delays[origin] = delay_ms
                        if len(delays) == samples:
                            print(f"SNTP BOARD PASS peer={board}:10124 round_trip_ms={delay_ms:.3f} recovered={int(drop_first)}")
                            if samples > 1:
                                values = delays.values()
                                print(f"SNTP BOARD samples={samples} min_ms={min(values):.3f} "
                                      f"median_ms={statistics.median(values):.3f} max_ms={max(values):.3f}")
                                first, last = min(delays, key=origins.get), max(delays, key=origins.get)
                                host_ns = origins[last] - origins[first]
                                board_ticks = (int.from_bytes(last, "big") -
                                               int.from_bytes(first, "big")) % ERA_Q32
                                if host_ns > 0 and 0 < board_ticks < ERA_Q32 // 2:
                                    rate_ppm = (board_ticks * 1_000_000_000 - host_ns * SECOND_Q32)
                                    rate_ppm = rate_ppm * 1_000_000 / (host_ns * SECOND_Q32)
                                    print(f"SNTP BOARD relative_rate_ppm={rate_ppm:+.1f} "
                                          f"host_span_s={host_ns / 1_000_000_000:.3f}")
                            return
    raise TimeoutError(f"Received {len(delays)}/{samples} SNTP samples after {len(origins)} fixture replies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", help="IPv4 address of the host interface on the board subnet")
    parser.add_argument("--port", type=int, default=10123)
    parser.add_argument("--verify-board", metavar="IPV4", help="require a correlated board sample over OpenOCD RTT")
    parser.add_argument("--rtt-port", type=int, default=9090)
    parser.add_argument("--timeout", type=int, default=50)
    parser.add_argument("--samples", type=int, default=1, help="number of distinct board samples to verify")
    parser.add_argument("--drop-first", action="store_true", help="verify timeout and reject a late reply on the next query")
    args = parser.parse_args()
    if (args.drop_first or args.samples != 1) and not args.verify_board:
        parser.error("--drop-first and --samples require --verify-board")
    socket.inet_pton(socket.AF_INET, args.address)
    if args.verify_board:
        socket.inet_pton(socket.AF_INET, args.verify_board)
        if args.timeout <= 0 or args.samples <= 0:
            parser.error("--timeout and --samples must be positive")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind((args.address, args.port))
        print(f"SNTP fixture listening on {args.address}:{args.port}", flush=True)
        if args.verify_board:
            verify_board(peer, args.verify_board, args.rtt_port, args.timeout,
                         drop_first=args.drop_first, samples=args.samples)
            return
        while True:
            request, source = peer.recvfrom(49)
            reply = reply_to(request)
            if reply is not None:
                peer.sendto(reply, source)
                print(f"SNTP fixture replied to {source[0]}:{source[1]}", flush=True)


if __name__ == "__main__":
    main()
