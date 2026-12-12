"""Compile a standalone MMS test server against the selected peer build."""
import os
from pathlib import Path
import subprocess


def build_server(name, source, build, destination, packaged=False):
    libs = ["-lws2_32", "-lwinmm"] if os.name == "nt" else ["-pthread", "-lpcap"]
    if packaged and os.name == "nt":
        libs += ["-lwpcap", "-liphlpapi"]
    peer = destination / (name + (".exe" if os.name == "nt" else ""))
    flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging"]
    subprocess.run(flags + ["-I" + str(build / "config")] + ["-I" + str(source / p) for p in includes]
            + [str(Path(__file__).with_name(name + ".c")), str(build / "src/libiec61850.a"),
               str(build / "hal/libhal.a"), *libs, "-o", str(peer)], check=True, timeout=240)
    return peer
