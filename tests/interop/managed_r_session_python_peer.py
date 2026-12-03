"""Finite UDP consumer of the installed Python binding; original public test keys only."""
from pathlib import Path
import socket
import sys
import time

from openiec61850 import Library
from openiec61850_r_session import (RSessionSender, RSessionReceiver, RSessionHeader,
    RSessionScope, RSessionSecurity, RSessionPolicy, RSessionPayload, RSessionError)

OPERATION_FAILED = 8
MALFORMED_INPUT = 3

def main():
    if len(sys.argv) != 10:
        raise ValueError("library direction protocol profile local-port remote-port fixtures count version")
    library, direction, protocol, profile, local, remote, fixtures, expected, version = sys.argv[1:]
    profile, local, remote, expected, version = map(int, (profile, local, remote, expected, version))
    if direction not in ("send", "receive") or protocol not in ("goose", "sv") or expected != 2:
        raise ValueError("Unsupported finite peer operation")
    kind = 1 if protocol == "goose" else 2
    encryption = 1 if profile in (4, 11) else 2 if profile == 5 else 0
    signature = profile if profile in (1, 2, 3, 6, 7, 8) else 2 if profile == 11 else 0
    if (version not in (1, 2) or version == 1 and (direction != "receive" or profile not in (0, 1, 2, 3, 6, 7, 8))
            or version == 2 and profile not in (0, 2, 3, 4, 5, 11)):
        raise ValueError("Unsupported security profile")
    key_id = 0x01020304
    key = bytes(range(16 if encryption == 1 else 32)) if profile else b""
    security = RSessionSecurity(key_id, key, encryption, signature, profile == 0)
    pinned_publisher = direction == "receive" and version == 2
    policy = RSessionPolicy(2 if pinned_publisher else 1, int(pinned_publisher), 2048, 2, 1800)
    library = Library(library)
    scope = RSessionScope(42, key_id, 1)
    if direction == "send":
        try:
            policy.validate_pinned_receiver(library, security)
            outcome = "accepted"
        except RSessionError as error:
            if profile != 11 or error.status != OPERATION_FAILED:
                raise
            outcome = "refused"
        if (outcome == "refused") != (profile == 11):
            raise ValueError("Wrong profile admission")
        print(f"RSESSION-MANAGED PREFLIGHT python {outcome} PASS", flush=True)
        # The raw profile is still sent in the refusal row to reproduce the peer defect.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as port:
        port.bind(("127.0.0.1", local)); port.connect(("127.0.0.1", remote)); port.settimeout(5)
        print("READY", flush=True)
        if direction == "send":
            if sys.stdin.readline().strip() != "GO": raise ValueError("Missing explicit send admission")
            reservations = []
            def reserve():
                reservations.append(1)
                if len(reservations) != 1: raise ValueError("Unexpected repeated reservation")
                return b"\x07"*8  # Isolated RAM fixture namespace, not a durable backend.
            owner = (RSessionSender.try_create_reserved(library, RSessionHeader(kind, 0, key_id), security,
                        reserve, policy=policy) if encryption else
                     RSessionSender(library, RSessionHeader(kind, 0, key_id), security,
                        nonce_prefix=b"\x07"*8, policy=policy))
            with owner as sender:
                for count in range(expected):
                    apdu = (Path(fixtures) / f"{protocol}-{count}.apdu").read_bytes()
                    sender.prepare([RSessionPayload(kind, 0x1000 if kind == 1 else 0x4000, apdu)])
                    def transmit(packet):
                        if port.send(packet) != len(packet): raise ValueError("Partial UDP send")
                        return True
                    if not sender.flush(transmit): raise ValueError("Unexpected test backpressure")
                    time.sleep(0.02)
                if sender.info().next_sequence != 2 or sender.info().pending_octets:
                    raise ValueError("Wrong sender lifecycle")
            if encryption:
                if len(reservations) != 1: raise ValueError("Missing source call")
                print("RSESSION-MANAGED EPOCH python reservations=1 PASS", flush=True)
        else:
            port.setblocking(False)
            with RSessionReceiver(library, kind, scope, security, policy=policy, protocol_version=version) as receiver:
                for count in range(expected):
                    source_apdu = (Path(fixtures) / f"{protocol}-{count}.apdu").read_bytes() if version == 1 else None
                    refusals = [MALFORMED_INPUT, OPERATION_FAILED, OPERATION_FAILED, MALFORMED_INPUT] if version == 1 else []
                    if version == 1 and signature:
                        refusals.extend([OPERATION_FAILED, MALFORMED_INPUT])
                    refused = 0
                    packet = None
                    def read(_capacity):
                        nonlocal packet
                        try:
                            packet = port.recv(65535)  # Preserve the entire IPv4 datagram.
                        except BlockingIOError:
                            return None
                        return packet
                    def consume(message):
                        if refused != len(refusals):
                            raise ValueError("Invalid V1 datagram reached consumer")
                        if (message.header != RSessionHeader(kind, count, key_id) or len(message.payloads) != 1
                                or message.payloads[0].app_id != (0x1000 if kind == 1 else 0x4000)
                                or message.payloads[0].kind != kind or not message.payloads[0].apdu):
                            raise ValueError("Wrong authenticated payload metadata")
                        if source_apdu is not None and message.payloads[0].apdu != source_apdu:
                            raise ValueError("V1 APDU differs from source fixture")
                        return True
                    deadline = time.monotonic() + 4
                    while True:
                        try:
                            if receiver.poll(read, scope=scope, consumer=consume) is True:
                                break
                        except RSessionError as error:
                            if refused == len(refusals) or error.status != refusals[refused]:
                                raise
                            if receiver.info().highest != (count - 1 if count else None):
                                raise ValueError("Invalid V1 packet advanced replay")
                            refused += 1
                        if time.monotonic() >= deadline: raise TimeoutError("Missing admitted datagram")
                        time.sleep(0.002)
                    try:
                        receiver.poll(lambda _: packet, scope=scope,
                                      consumer=lambda _: (_ for _ in ()).throw(ValueError("Replay reached consumer")))
                    except RSessionError: pass
                    else: raise ValueError("Replay was accepted")
                if receiver.info().highest != 1: raise ValueError("Missing committed watermark")
            if version == 1:
                print(f"RSESSION-MANAGED V1-REFUSALS python packets={refused * expected} PASS", flush=True)
            print("RSESSION-MANAGED POLL python packets=2 replay=2 PASS", flush=True)
    print(f"RSESSION-MANAGED python {direction} {protocol} {profile} packets=2 PASS", flush=True)

if __name__ == "__main__": main()
