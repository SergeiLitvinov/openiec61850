"""Observe an independently generated journal reply through public APIs only."""
from pathlib import Path
import socket
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]


def main():
    source = ROOT / ".standards/upstream/libiec61850"
    pin = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(source), "status", "--porcelain"], text=True).strip()
    if pin != "664aa00b447292afdf86330745df1b25328aa98f" or dirty:
        raise RuntimeError("Unexpected or dirty independent source")
    build = ROOT / "target/upstream-peer-build"
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong independent build identity")
    includes = ("hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging")
    for name in ("upstream_lcb_server", "upstream_stm32_services_client"):
        subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I"+str(build / "config")]
                       + ["-I"+str(source / item) for item in includes]
                       + [str(ROOT / f"tests/interop/{name}.c"), str(build / "src/libiec61850.a"),
                          str(build / "hal/libhal.a"), "-lws2_32", "-lwinmm", "-o",
                          str(ROOT / f"target/interop/{name}.exe")], check=True)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(1)
        proxy.settimeout(10)
        server = subprocess.Popen([str(ROOT / "target/interop/upstream_lcb_server.exe"), str(port), "record"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        client = None
        captured = bytearray()
        lines = []
        ready = threading.Event()
        def observe():
            for line in server.stdout:
                lines.append(line)
                if b"LISTENING" in line:
                    ready.set()
        observer = threading.Thread(target=observe)
        observer.start()
        try:
            assert ready.wait(10), "Independent server did not announce listener"
            client = subprocess.Popen([str(ROOT / "target/interop/upstream_stm32_services_client.exe"),
                                       "127.0.0.1", str(proxy.getsockname()[1]), "PeerLD0/LLN0$firstlog"])
            downstream, _ = proxy.accept()
            with downstream, socket.create_connection(("127.0.0.1", port), timeout=10) as upstream:
                def copy(sender, receiver, capture):
                    try:
                        while block := sender.recv(4096):
                            if capture:
                                captured.extend(block)
                            receiver.sendall(block)
                    except (ConnectionError, OSError):
                        pass
                    finally:
                        try:
                            receiver.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                thread = threading.Thread(target=copy, args=(downstream, upstream, False))
                thread.start()
                copy(upstream, downstream, True)
                thread.join(timeout=10)
                assert not thread.is_alive()
            result = client.wait(timeout=10)
            (ROOT / "target/interop/journal-peer-response.bin").write_bytes(captured)
            print("PUBLIC-API WIRE", captured.hex(), flush=True)
            assert result == 0, f"Independent journal client failed: {result}"
        finally:
            if client is not None and client.poll() is None:
                client.kill()
                client.wait()
            try:
                server.stdin.write(b"\n")
                server.stdin.close()
                server.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                server.kill()
                server.wait()
            observer.join(timeout=10)
            assert not observer.is_alive(), "Independent server output did not close"


if __name__ == "__main__":
    main()
