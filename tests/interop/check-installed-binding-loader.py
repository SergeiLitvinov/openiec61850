"""Exercise installed Python and .NET bindings against local SDK load failures."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def python_consumer(missing, invalid, no_version, wrong_version, incomplete, native):
    from openiec61850 import Cancellation, Library

    for name, error in ((missing, OSError), (invalid, OSError), (no_version, AttributeError),
                        (wrong_version, RuntimeError), (incomplete, AttributeError)):
        try:
            Library(name)
        except error:
            continue
        raise AssertionError(f"Accepted invalid native library: {name}")
    library = Library(native)
    with Cancellation(library) as token:
        token.request()
    print("PASS Python installed loader")


def verify():
    native = Path(os.environ["OPENIEC61850_LIBRARY"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="openiec installed loader ") as folder:
        work = Path(folder)
        # Use bare filenames to check that relative paths resolve in the caller's directory.
        names = [label + native.suffix for label in ("absent", "invalid", "no-version", "wrong-abi", "partial")]
        (work / names[1]).write_bytes(b"not a loadable module")
        for name, symbol, version in ((names[2], "fixture_marker", 1),
                                      (names[3], "openiec61850_abi_version", 2),
                                      (names[4], "openiec61850_abi_version", 1)):
            source = work / "fixture.c"
            source.write_text(f"#include <stdint.h>\nuint32_t {symbol}(void) {{ return {version}; }}\n",
                              encoding="ascii")
            subprocess.run(["gcc" if os.name == "nt" else "cc", "-shared", "-fPIC", source,
                            "-o", work / name], check=True)
        args = [*names, str(native)]
        subprocess.run([sys.executable, "-I", Path(__file__).resolve(), "--consumer", *args],
                       cwd=work, check=True, timeout=30)
        subprocess.run([os.environ["OPENIEC61850_DOTNET"], os.environ["OPENIEC61850_DOTNET_SMOKE"],
                        "--loader", *args], cwd=work, check=True, timeout=30)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--consumer"]:
        python_consumer(*sys.argv[2:])
    else:
        verify()
