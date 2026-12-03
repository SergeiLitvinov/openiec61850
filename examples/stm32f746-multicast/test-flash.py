"""Explicit Flash programming with a verified full backup and offline image/startup gate."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import socket
import time


class Probe:
    def __enter__(self):
        self.socket = socket.create_connection(("127.0.0.1", 6666), timeout=5)
        self.socket.settimeout(180)
        return self

    def __exit__(self, *_):
        self.socket.close()

    def command(self, command):
        request = 'set c [catch {'+command+'} r]; format "%d\\n%s" $c $r'
        self.socket.sendall(request.encode()+b"\x1a")
        response = bytearray()
        while not response.endswith(b"\x1a"):
            block = self.socket.recv(65536)
            if not block:
                raise RuntimeError("Probe disconnected")
            response.extend(block)
        code, _, result = response[:-1].decode(errors="replace").partition("\n")
        if code != "0":
            raise RuntimeError(command+": "+result)
        print(command, result, flush=True)
        return result


def quoted(path):
    value = path.resolve().as_posix()
    if any(c in value for c in "{}\r\n"):
        raise ValueError("Unsupported probe path")
    return "{"+value+"}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--program", action="store_true", help="explicitly replace Flash after full verified backup")
    parser.add_argument("--no-rtt", action="store_true", help="use a programming-only probe without an RTT session")
    args = parser.parse_args()
    if not args.program:
        parser.error("Programming requires explicit --program")
    if args.backup.exists():
        parser.error("Backup already exists; preserve it and select a fresh backup path")
    spec = importlib.util.spec_from_file_location("image_inspector", Path(__file__).with_name("inspect-image.py"))
    inspector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inspector)
    data = args.elf.read_bytes()
    print("IMAGE", inspector.inspect(data, "ied-flash"), "SHA256", hashlib.sha256(data).hexdigest(), flush=True)
    with Probe() as probe:
        if not args.no_rtt:
            probe.command("rtt stop")
        probe.command("reset halt")
        probe.command("flash probe 0")
        # STM32F746NG board acceptance is bounded to the actual probed 1 MiB bank.
        bank = probe.command("flash info 0")
        if "0x00100000" not in bank and "1024" not in bank:
            raise RuntimeError("Unexpected Flash bank; no erase/write performed")
        probe.command("dump_image "+quoted(args.backup)+" 0x08000000 0x100000")
        original = args.backup.read_bytes()
        if len(original) != 0x100000:
            raise RuntimeError("Incomplete backup; no erase/write performed")
        probe.command("verify_image "+quoted(args.backup)+" 0x08000000 bin")
        print("BACKUP", args.backup.resolve(), "SHA256", hashlib.sha256(original).hexdigest(), flush=True)
        start = time.monotonic()
        probe.command("flash write_image erase "+quoted(args.elf))
        print("PROGRAM seconds", time.monotonic()-start, flush=True)
        start = time.monotonic()
        probe.command("verify_image "+quoted(args.elf))
        print("VERIFY seconds", time.monotonic()-start, flush=True)
        probe.command("reset run")
        if not args.no_rtt:
            probe.command('rtt setup 0x20010000 0x40000 "SEGGER RTT"')
            probe.command("rtt start")
    print("PASS Flash write/verify/reset; power-cycle and network acceptance are separate", flush=True)


if __name__ == "__main__":
    main()
