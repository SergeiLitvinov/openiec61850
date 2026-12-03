"""Original lab APDUs generated only through the library's public frame C API.

No received peer bytes, vendor fixtures or second BER codec are used. The untagged
frame headers are fixed by these test inputs; only the original encoded APDU is kept.
"""
import ctypes as C
from pathlib import Path
import struct

P, Z, U32 = C.c_void_p, C.c_size_t, C.c_uint32

class Bytes(C.Structure):
    _fields_ = [("data", P), ("length", Z)]
class Limits(C.Structure):
    _fields_ = [(name, Z) for name in ("frame", "apdu", "string", "entries", "data")]
class Header(C.Structure):
    _fields_ = [("destination", C.c_uint8*6), ("source", C.c_uint8*6),
                ("app_id", C.c_uint16), ("reserved1", C.c_uint16), ("reserved2", C.c_uint16),
                ("vlan_id", C.c_uint16), ("has_vlan", C.c_uint8), ("priority", C.c_uint8), ("dei", C.c_uint8)]
class Goose(C.Structure):
    _fields_ = [(name, Bytes) for name in ("control", "dataset", "id", "data", "security")] + [
        ("timestamp", C.c_uint8*8)] + [(name, U32) for name in ("ttl", "state", "sequence", "revision", "entries")] + [
        (name, C.c_uint8) for name in ("simulation", "commissioning", "has_id", "has_security")]
class Sv(C.Structure):
    _fields_ = [(name, Bytes) for name in ("stream", "dataset", "sample")] + [
        ("reference", C.c_uint8*8), ("revision", U32), ("count", C.c_uint16),
        ("rate", C.c_uint16), ("mode", C.c_uint16), ("synchronization", C.c_uint8), ("flags", C.c_uint8)]

def generate(library, directory):
    """Return the four APDU paths after native capacity/shape checks; no library retained."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    native = C.CDLL(str(library))
    goose = native.openiec61850_goose_encode_frame
    goose.argtypes = [Limits, Header, Goose, P, Z, C.POINTER(Z)]
    goose.restype = C.c_int32
    sv = native.openiec61850_sv_encode_frame
    sv.argtypes = [Limits, Header, U32, C.POINTER(Sv), Z, P, Z, C.POINTER(Z)]
    sv.restype = C.c_int32
    limits = Limits(512, 480, 128, 4, 128)
    paths = []
    for protocol in ("goose", "sv"):
        for count in (0, 1):
            buffers = []
            def span(data):
                value = C.create_string_buffer(data)
                buffers.append(value)
                return Bytes(C.addressof(value), len(data))
            header = Header()
            header.source[:] = [2, 0, 0, 0xf7, 0x46, 1]
            header.destination[:] = [1, 0x0c, 0xcd, 1 if protocol == "goose" else 4, 0x7f, 1]
            header.app_id = 0x1000 if protocol == "goose" else 0x4000
            output, written = C.create_string_buffer(512), Z()
            if protocol == "goose":
                value = Goose()
                value.control = span(b"F746LD/LLN0$GO$lab")
                value.dataset = span(b"F746LD/LLN0$lab")
                value.id = span(b"F746_LAB")
                value.data = span(bytes([0x83, 1, 0xff if count else 0]))
                value.timestamp[7] = 0x7f
                value.ttl, value.state, value.revision, value.entries, value.has_id = 1000, count+1, 1, 1, 1
                status = goose(limits, header, value, output, len(output), C.byref(written))
            else:
                value = Sv()
                value.stream = span(b"F746_LAB_SV")
                value.sample = span(b"".join(struct.pack(">iI", (count-50)*(channel+1), 0x800) for channel in range(4)))
                value.revision, value.count, value.rate, value.flags = 1, count, 100, 4
                # SmpMod is explicitly absent: the pinned receiver rejects its publisher's
                # two-byte optional field. Do not patch received APDUs or change codecs.
                status = sv(limits, header, 1, C.byref(value), 1, output, len(output), C.byref(written))
            if status:
                raise RuntimeError(f"Native {protocol} fixture encode failed: {status}")
            frame = output.raw[:written.value]
            ethertype = b"\x88\xb8" if protocol == "goose" else b"\x88\xba"
            if frame[12:14] != ethertype or struct.unpack(">H", frame[16:18])[0] != len(frame)-14:
                raise RuntimeError("Unexpected native untagged frame layout")
            path = directory / f"{protocol}-{count}.apdu"
            path.write_bytes(frame[22:])
            paths.append(path)
    return paths
