"""Separate pinned public-API producer and native ABI consumer; no mixed linking."""
from pathlib import Path
import hashlib
import importlib.util
import os
import re

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("scalar_peer", Path(__file__).with_name("run-iec-values-peer-test.py"))
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)


def validate_vectors(text):
    lines = text.splitlines()
    if len(lines) != 131076 or lines[-1] != "END 131072 3":
        raise ValueError("Missing BinaryTime vector coverage/totals")
    for index, line in enumerate(lines[:-1]):
        match = re.fullmatch(r"B (4|6) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9a-f]+)", line)
        if not match:
            raise ValueError("Malformed vector")
        width, day, millis, decoded = map(int, match.groups()[:4])
        expected = (6, index // 2, 0 if index % 2 == 0 else 86399999) if index < 131072 else (4, 0, (0, 1, 86399999)[index-131072])
        if (width, day, millis) != expected or decoded != (441763200000 + day*86400000 + millis if width == 6 else millis):
            raise ValueError("Missing/repeated/out-of-order or inconsistent vector")
        if len(match[5]) != 2*(width+2) or not match[5].startswith("8c" + ("06" if width == 6 else "04")):
            raise ValueError("Invalid BinaryTime TLV framing")


def main():
    execute = BASE.execute
    source = ROOT/".standards/upstream/libiec61850"
    if execute(["git", "-C", source, "rev-parse", "HEAD"]).strip() != BASE.PIN or execute(["git", "-C", source, "status", "--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty peer checkout")
    build = ROOT/"target/upstream-peer-build"
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build/"CMakeCache.txt").read_text(encoding="utf-8").casefold():
        raise RuntimeError("Wrong independent comparison build")
    execute(["cmake", "--build", build, "--target", "iec61850", "--parallel", "2"])
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    destination = ROOT/"target/interop"
    destination.mkdir(parents=True, exist_ok=True)
    peer, native = (destination/name for name in ("upstream_binary_time_vectors.exe", "native_binary_time_consumer.exe"))
    library = ROOT/"target/debug/openiec61850_ffi.dll"
    flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
    includes = ("hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging")
    execute(flags+["-I"+str(build/"config")]+["-I"+str(source/i) for i in includes]+[ROOT/"tests/interop/upstream_binary_time_vectors.c", build/"src/libiec61850.a", build/"hal/libhal.a", "-lws2_32", "-lwinmm", "-o", peer])
    execute(flags+["-I"+str(ROOT/"crates/openiec61850-ffi/include"), ROOT/"tests/interop/native_binary_time_consumer.c", library, "-o", native])
    for label, path in (("PEER "+BASE.PIN, peer), ("NATIVE", native), ("LIBRARY", library)):
        print(label+" SHA256 "+hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)
    vectors = execute([peer])
    validate_vectors(vectors)
    env = dict(os.environ, PATH=str(library.parent)+os.pathsep+os.environ.get("PATH", ""))
    output = execute([native], input_text=vectors, env=env)
    if output != "NATIVE BINARY TIME PASS dated=131072 time_only=3\n":
        raise RuntimeError("Missing native acceptance: "+output)
    print(output, end="", flush=True)


if __name__ == "__main__":
    main()
