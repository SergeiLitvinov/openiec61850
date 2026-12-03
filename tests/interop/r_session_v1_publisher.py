"""Authored V1 UDP publisher using only Python stdlib and input application APDUs."""
import hashlib
import hmac
from pathlib import Path
import socket
import struct
import sys

KEY_ID = 0x01020304
TAG_LENGTH = {0: 0, 1: 10, 2: 16, 3: 32, 6: 10, 7: 16, 8: 32}


def packet(protocol, signature, sequence, apdu):
    session, element, app_id = (0xa1, 0x81, 0x1000) if protocol == "goose" else (0xa2, 0x82, 0x4000)
    payload = struct.pack(">BBHH", element, 0, app_id, len(apdu)) + apdu
    frame = bytes((1, 0x40, session, 0x18, 0x80, 0x12))
    frame += struct.pack(">IIHIHBBII", len(payload) + 20, sequence, 1, 0, 0, 0, signature, KEY_ID, len(payload))
    frame += payload
    if signature:
        length = TAG_LENGTH[signature]
        frame += bytes((0x85, length)) + hmac.new(bytes(range(32)), frame, hashlib.sha3_256 if signature >= 6 else hashlib.sha256).digest()[:length]
    return frame


def malformed_packets(valid, signature):
    version = valid[:14] + b"\x00\x02" + valid[16:]
    algorithm = valid[:23] + bytes(((signature + 1) % 4,)) + valid[24:]
    encrypted = valid[:22] + b"\x01" + valid[23:]
    trailing = valid + b"\x00"
    if signature:
        return (version, algorithm, encrypted, trailing, valid[:-1] + bytes((valid[-1] ^ 1,)), valid[:-1])
    return version, algorithm, encrypted, trailing


def main():
    protocol, profile, remote, local, fixtures = sys.argv[1:]
    signature = int(profile)
    if protocol not in ("goose", "sv") or signature not in TAG_LENGTH:
        raise ValueError("Unsupported authored V1 profile")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as port:
        port.bind(("127.0.0.1", int(local)))
        for sequence in range(2):
            apdu = (Path(fixtures) / f"{protocol}-{sequence}.apdu").read_bytes()
            data = packet(protocol, signature, sequence, apdu)
            for candidate in (*malformed_packets(data, signature), data):
                if port.sendto(candidate, ("127.0.0.1", int(remote))) != len(candidate):
                    raise RuntimeError("Partial UDP send")
    print(f"RSESSION send {protocol} {profile} PASS")


if __name__ == "__main__":
    main()
