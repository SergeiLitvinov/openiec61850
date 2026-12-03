"""Exercise engineering subprocess log forwarding and the board capture exporter on synthetic data."""
import io
import json
import logging
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def check(tool, directory):
    fixture = ROOT / "crates/openiec61850-scl/tests/fixtures/v1/ed2_1.cid"
    model = fixture.read_bytes().replace(b"TestIED", b"CanaryIED")
    source = directory / "private-path.cid"
    source.write_bytes(model)
    logs = io.StringIO()
    logger = logging.Logger("engineering")
    logger.addHandler(logging.StreamHandler(logs))

    def invoke(action, *extra):
        result = subprocess.run([tool, "--log-safe", action, "--input", source,
                                 "--edition", "2.1", *extra], capture_output=True)
        logger.warning("%s%s", result.stdout.decode(), result.stderr.decode())
        return result

    assert invoke("validate").returncode == 0
    for action in ("roundtrip", "c", "rust", "manifest"):
        denied = invoke(action)
        assert denied.returncode and not denied.stdout and denied.stderr.strip() == b"SCL operation failed"
        artifact = directory / action
        saved = invoke(action, "--output", artifact)
        assert saved.returncode == 0 and not saved.stdout and not saved.stderr
        contents = artifact.read_bytes()
        if action == "roundtrip":
            assert contents == model
        elif action == "manifest":
            assert b"input_sha256=" in contents and b"CanaryIED" not in contents
        else:
            assert contents
    source.write_bytes(model.replace(b' bType="BOOLEAN"', b' bType="PrivateInvalidType"'))
    failed = invoke("validate")
    assert failed.returncode and failed.stderr.strip() == b"SCL operation failed"

    payload = b"private-frame-contents"
    frame = bytes.fromhex("010ccd01000100112233445588b8") + payload
    raw = directory / "recording"
    raw.write_bytes(b"GRX2" + struct.pack("<IQI", len(frame), 123, 1) + frame
                    + b"GRS3" + struct.pack("<9IQ", 1000, 1, 0, 1, 0, 0, 0, 0, 0, 1))
    capture, summary = directory / "traffic.pcap", directory / "summary.json"
    subprocess.run([sys.executable, ROOT / "examples/stm32f746-multicast/export-goose-rx.py",
                    raw, source, capture, summary, "--clock-error-ppm", "1"], check=True)
    assert capture.read_bytes()[40:] == frame
    metrics = json.loads(summary.read_text())
    assert metrics["complete"] and metrics["frames_in_pcap"] == 1
    logger.info("%s", metrics)
    for marker in ("CanaryIED", "private-path", "private-frame-contents", "PrivateInvalidType",
                   "Keep &amp; preserve", frame.hex(), payload.hex()):
        assert marker not in logs.getvalue(), marker


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        check(sys.argv[1], Path(temp))
    print("PASS engineering exports, PCAP contents and application log forwarding")
