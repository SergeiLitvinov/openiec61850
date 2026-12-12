"""Apple Silicon SDK binary checks."""
import re
import subprocess

DEPLOYMENT = "15.0"
DYLIB = "libopeniec61850_ffi.dylib"
LIBRARIES = (DYLIB, "libopeniec61850_ffi.a", "libopeniec61850_driver.a")


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def deployment(binary):
    commands = re.split(r"(?m)^Load command \d+\s*$", output("otool", "-l", binary))
    versions = [c for c in commands if re.search(r"\bcmd LC_(BUILD_VERSION|VERSION_MIN_\w+)\b", c)]
    if len(versions) != 1 or "cmd LC_BUILD_VERSION" not in versions[0]:
        raise ValueError(f"ambiguous or missing Mach-O build version: {binary}")
    platforms = re.findall(r"\bplatform\s+(\S+)", versions[0].lower())
    minimum = re.findall(r"\bminos\s+(\S+)", versions[0])
    if platforms not in (["1"], ["macos"]) or minimum not in ([DEPLOYMENT], [DEPLOYMENT + ".0"]):
        raise ValueError(f"expected macOS {DEPLOYMENT}: {binary}, {platforms}, {minimum}")


def dependencies(lib):
    for name in LIBRARIES:
        if output("lipo", "-archs", lib / name) != "arm64":
            raise ValueError(f"expected arm64: {name}")
    identity = "@rpath/" + DYLIB
    if output("otool", "-D", lib / DYLIB).splitlines()[1:] != [identity]:
        raise ValueError("non-relocatable dylib ID")
    imports = [line.strip().split(" (", 1)[0]
               for line in output("otool", "-L", lib / DYLIB).splitlines()[1:]]
    if not imports or imports.pop(0) != identity or not imports:
        raise ValueError("missing Mach-O install name or dependencies")
    for name in imports:
        if not name.startswith(("/usr/lib/", "/System/Library/Frameworks/")) or ".." in name.split("/"):
            raise ValueError(f"non-system dependency: {name}")
    return sorted(imports)
