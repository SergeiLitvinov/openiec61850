"""Offline MAC capture replay, synthetic 4000 Hz timestamps."""
import io
import runpy
import struct
from pathlib import Path

export = runpy.run_path(str(Path(__file__).with_name("export-goose-rx.py")))["export"]


def check(sv):
    prefix = b"SV" if sv else b"GR"
    raw = bytearray()
    expected = bytearray()

    def status(n, drops=0):
        return prefix + b"S4" + struct.pack("<9IQ2I", 216000000, n, 0, n, drops, 0, 0, 0, 0, n+1, 0, 20)

    raw.extend(status(0))
    for i in range(4001):
        kind = ("88b5" if i == 0 else "88ba") if sv else "88b8"
        tag = ["", "81000001", "88a8000281000001"][i % 3]
        frame = bytes(12) + bytes.fromhex(tag + kind) + bytes([i % 256]) * 100
        ns = (i+1)*250000
        raw.extend(prefix + b"X3" + struct.pack("<IQII", len(frame), ns, i+1, 20) + frame)
        expected.extend(struct.pack("<4I", *divmod(ns, 10**9), len(frame), len(frame)) + frame)
    out = io.BytesIO()
    result, issues = export(io.BytesIO(raw + status(4001)), out)
    assert not issues, issues
    assert out.getvalue()[24:] == expected
    if sv:
        assert result["sv_frames"] == 4000 and result["marker_frames"] == 1
    else:
        assert result["goose_frames"] == 4001
    assert export(io.BytesIO(raw + status(4002, 1)), io.BytesIO())[1]


if __name__ == "__main__":
    check(True)
    check(False)
    print("SV and GOOSE export PASS")
