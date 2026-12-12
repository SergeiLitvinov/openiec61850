"""Recompute the four project-authored L2 test packets with Python and OpenSSL 3."""
import argparse
import ctypes as c
from ctypes.util import find_library
import hmac
from pathlib import Path
import struct
import sys


def gmac(key, iv, message):
    name = find_library("crypto")
    if sys.platform == "win32":
        import _ssl
        name = str(next(Path(_ssl.__file__).parent.glob("libcrypto-3*.dll")))
    lib = c.CDLL(name)
    ptr = c.c_void_p
    def function(name, result, *args):
        f = getattr(lib, name)
        f.argtypes, f.restype = args, result
        return f
    new = function("EVP_CIPHER_CTX_new", ptr)
    free = function("EVP_CIPHER_CTX_free", None, ptr)
    init = function("EVP_EncryptInit_ex", c.c_int, ptr, ptr, ptr, ptr, ptr)
    ctrl = function("EVP_CIPHER_CTX_ctrl", c.c_int, ptr, c.c_int, c.c_int, ptr)
    update = function("EVP_EncryptUpdate", c.c_int, ptr, ptr, ptr, ptr, c.c_int)
    final = function("EVP_EncryptFinal_ex", c.c_int, ptr, ptr, ptr)
    cipher = function(f"EVP_aes_{len(key)*8}_gcm", ptr)
    ctx = new()
    if not ctx:
        raise RuntimeError("OpenSSL context")
    tag, count = c.create_string_buffer(16), c.c_int()
    try:
        if not (init(ctx, cipher(), None, None, None)
                and ctrl(ctx, 9, len(iv), None)  # EVP_CTRL_AEAD_SET_IVLEN
                and init(ctx, None, None, key, iv)
                and update(ctx, None, c.byref(count), message, len(message))
                and final(ctx, tag, c.byref(count))
                and ctrl(ctx, 16, 16, tag)):  # EVP_CTRL_AEAD_GET_TAG
            raise RuntimeError("OpenSSL GMAC")
        return tag.raw
    finally:
        free(ctx)


def crc(data):
    # MSB-first polynomial with reflected input and output.
    value = 65535
    for byte in data:
        for index in range(8):
            carry = ((value >> 15) ^ (byte >> index)) & 1
            value = ((value << 1) & 65535) ^ (0x1021 if carry else 0)
    return int(f"{value ^ 65535:016b}"[::-1], 2).to_bytes(2, "little")


def vectors():
    goose = bytes.fromhex("6124800167810101820164840800000000000000008501018601008801018a0101ab038301ff")
    sv = bytes.fromhex("6025800101a10ca00a8008670000018000000fa21230108001788201008301018501008702aabb")
    for apdu, kind, n, aes in [(goose, 0x88b8, 16, False), (sv, 0x88ba, 32, False),
                               (goose, 0x88b8, 16, True), (sv, 0x88ba, 32, True)]:
        iv = bytes(range(16))
        key = bytes([n + int(aes)]) * (n if aes else 32)
        auth = bytes.fromhex("8001018104670000008201ff")
        if aes:
            auth += bytes.fromhex("8310") + iv
        auth += bytes.fromhex("840401020304")
        size = 16 if aes else n
        ext = bytes([160, len(auth)+4+size, 164, len(auth)]) + auth
        header = struct.pack(">4H", kind, 0x1234, len(apdu)+8, len(ext)+size+2)
        message = header + crc(header) + apdu + ext
        tag = gmac(key, iv, message) if aes else hmac.digest(key, message, "sha256")[:size]
        yield (message + bytes([133, size]) + tag).hex()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    path = Path(__file__).resolve().parents[2] / "crates/openiec61850-r-session/tests/l2.hex"
    values = list(vectors())
    if parser.parse_args().write:
        path.write_text(chr(10).join(values) + chr(10), encoding="ascii", newline=chr(10))
    if values != path.read_text(encoding="ascii").splitlines():
        raise SystemExit("L2 vector mismatch")
    print("4 L2 reference packets verified")
