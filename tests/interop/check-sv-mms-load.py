"""Drive the installed C SV publisher/subscribers while the same IED serves MMS over TCP."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from threading import Barrier

from openiec61850 import Client, Library

ROOT = Path(__file__).resolve().parents[2]


def station():
    xml = (ROOT / "crates/openiec61850-scl/tests/fixtures/v1/ed2_1.cid").read_text("utf-8")
    addresses = []
    controls = []
    for i in range(2):
        addresses.append(f'<SMV ldInst="LD0" cbName="sv{i}"><Address>'
                         '<P type="MAC-Address">01-0C-CD-04-00-01</P><P type="APPID">4000</P>'
                         '<P type="VLAN-ID">002A</P><P type="VLAN-PRIORITY">4</P></Address></SMV>')
        controls.append(f'<SampledValueControl name="sv{i}" smvID="MU01" datSet="events" confRev="{11+i}" '
                        'nofASDU="1" smpRate="1000" smpMod="SmpPerSec" multicast="true"/>')
    return xml.replace('  <IED ', '<Communication><SubNetwork name="local" type="8-MMS">'
                       '<ConnectedAP iedName="TestIED" apName="AP1">' + ''.join(addresses) +
                       '</ConnectedAP></SubNetwork></Communication><IED ').replace(
                           '<ReportControl ', ''.join(controls) + '<ReportControl ')


def exercise(lib, address):
    ready = Barrier(2)
    def reader():
        with Client(lib, address) as client:
            ready.wait(timeout=5)
            for _ in range(128):
                assert client.read("TestIEDLD0/LLN0.Mod.stVal", "ST") == bytes((0x83, 1, 0))
            client.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        clients = [pool.submit(reader) for _ in range(2)]
        for result in clients:
            result.result(timeout=30)



def verify():
    library = Path(os.environ["OPENIEC61850_LIBRARY"]).resolve(strict=True)
    header = Path(os.environ["OPENIEC61850_HEADER"]).resolve(strict=True)
    env = os.environ.copy()
    for key in ("PATH", "LD_LIBRARY_PATH"):
        env[key] = os.pathsep.join((str(library.parent), env.get(key, "")))
    with tempfile.TemporaryDirectory(prefix="openiec-sv-mms-") as folder:
        work = Path(folder)
        executable = work / "sv-mms.exe"
        subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-UNDEBUG",
                        "-I", header.parent, ROOT / "crates/openiec61850-ffi/tests/sv_mms_load.c",
                        library, "-o", executable], check=True)
        model = work / "station.cid"
        model.write_text(station(), encoding="utf-8")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{probe.getsockname()[1]}"
        with subprocess.Popen([executable, address, model], cwd=work, env=env) as server:
            try:
                deadline = time.monotonic() + 10
                while not (work / "ready").exists():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"IED startup failed (exit {server.poll()})")
                    time.sleep(.01)
                exercise(Library(library), address)
                (work / "done").touch()
                if server.wait(timeout=5):
                    raise RuntimeError("SV/MMS consumer failed")
            finally:
                if server.poll() is None:
                    server.kill()


if __name__ == "__main__":
    verify()
