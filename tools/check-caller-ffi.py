"""Build/audit caller-only ARM staticlibs and link original C probes, without a device."""
from pathlib import Path
import argparse
import os
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "thumbv6m-none-eabi": ["-mcpu=cortex-m0", "-mthumb", "-mfloat-abi=soft"],
    "thumbv7em-none-eabihf": ["-mcpu=cortex-m7", "-mthumb", "-mfpu=fpv5-sp-d16", "-mfloat-abi=hard"],
}
EXPORTS = {"openiec61850_abi_version", "openiec61850_build_features"} | {
    "openiec61850_sntp_arena_" + suffix for suffix in ("layout", "init", "start", "poll", "stop", "deinit")
}
BASE_PACKAGES = {"openiec61850-ffi", "openiec61850-platform", "openiec61850-sntp"}
MMS_PACKAGES = BASE_PACKAGES | {
    "openiec61850-ber", "openiec61850-osi", "openiec61850-presentation",
    "openiec61850-acse", "openiec61850-mms", "time", "time-core", "deranged", "powerfmt", "num-conv",
}
R_SESSION_PACKAGES = BASE_PACKAGES | {
    "openiec61850-r-session", "aes-gcm", "aead", "crypto-common", "generic-array", "typenum",
    "aes", "cfg-if", "cipher", "inout", "ctr", "ghash", "opaque-debug", "polyval",
    "universal-hash", "subtle", "hmac", "digest", "block-buffer", "sha2", "sha3", "keccak",
}
PROFILES = {
    "goose": ("c-runtime,caller-goose", ["OPENIEC61850_CALLER_GOOSE"],
              BASE_PACKAGES | {"openiec61850-ethernet", "openiec61850-ber"}, ("openiec61850_goose_arena_", "openiec61850_goose_decode_frame", "openiec61850_goose_frame_plan_view", "openiec61850_sv_sample_"), 27),
    "sntp": ("c-runtime", [], BASE_PACKAGES, (), 8),
    "mms": ("c-runtime,caller-mms", ["OPENIEC61850_CALLER_MMS"], MMS_PACKAGES,
            ("openiec61850_arena_client_", "openiec61850_arena_report_", "openiec61850_arena_rcb_"), 223),
    "server": ("c-runtime,caller-server", ["OPENIEC61850_CALLER_SERVER"], MMS_PACKAGES,
               ("openiec61850_arena_",), 483),
    "server-goose": ("c-runtime,caller-server,caller-goose", ["OPENIEC61850_CALLER_SERVER", "OPENIEC61850_CALLER_GOOSE"],
                     MMS_PACKAGES | {"openiec61850-ethernet"},
                     ("openiec61850_arena_", "openiec61850_goose_arena_", "openiec61850_goose_decode_frame", "openiec61850_goose_frame_plan_view", "openiec61850_sv_sample_"), 505),
    "r-session": ("c-runtime,caller-r-session", ["OPENIEC61850_CALLER_R_SESSION", "OPENIEC61850_R_SESSION_LINK_PROBE"],
                  R_SESSION_PACKAGES, ("openiec61850_r_session_",), 32),
    "server-r-session": ("c-runtime,caller-server,caller-r-session",
                         ["OPENIEC61850_CALLER_SERVER", "OPENIEC61850_CALLER_R_SESSION", "OPENIEC61850_R_SESSION_LINK_PROBE"],
                         MMS_PACKAGES | R_SESSION_PACKAGES, ("openiec61850_arena_", "openiec61850_r_session_"), 507),
}
FORBIDDEN = re.compile(r"\b(?:malloc|calloc|realloc|free|__rust_alloc|__rust_dealloc|__rg_alloc|__rg_dealloc)\b|\s(?:std|alloc)::")


def run(args, *, env=None):
    result = subprocess.run([str(x) for x in args], cwd=ROOT, env=env, text=True,
                            capture_output=True, errors="replace", timeout=240)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, args)) + "\n" + result.stdout[-12000:] + result.stderr[-12000:])
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="arm-none-eabi-gcc")
    parser.add_argument("--targets", nargs="+", choices=TARGETS, default=list(TARGETS))
    parser.add_argument("--profiles", nargs="+", choices=PROFILES, default=list(PROFILES))
    args = parser.parse_args()
    # Keep the public tool name/directory when gcc is a versioned SDK symlink;
    # sibling nm/size executables follow that public prefix, not its resolved target.
    cc = Path(shutil.which(args.cc) or args.cc).absolute()
    if not cc.is_file():
        raise RuntimeError("Supply an installed ARM GNU compiler with --cc")
    suffix = cc.suffix
    prefix = cc.name.removesuffix("gcc" + suffix)
    nm, size = [cc.with_name(prefix + name + suffix) for name in ("nm", "size")]
    build = ROOT / "target/caller-ffi"
    build.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(build), CARGO_NET_OFFLINE="true")
    include = ROOT / "crates/openiec61850-ffi/include"
    sources = ROOT / "crates/openiec61850-ffi/tests"
    negative = build / "hosted-api-negative.c"
    negative.write_text('#define OPENIEC61850_CALLER_ONLY\n#include "openiec61850.h"\nvoid *p = (void *)&openiec61850_sntp_pool_create;\n', encoding="utf-8")
    for profile, target in ((profile, target) for profile in args.profiles for target in args.targets):
        flags = TARGETS[target]
        features, selection, expected_packages, prefixes, expected_exports = PROFILES[profile]
        defines = ["-D" + value for value in selection]
        run(["cargo", "rustc", "--locked", "-p", "openiec61850-ffi", "--lib", "--no-default-features",
             "--features", features, "--release", "--target", target, "--crate-type", "staticlib"], env=env)
        tree = run(["cargo", "tree", "--locked", "-p", "openiec61850-ffi", "--no-default-features", "--features", features,
                    "--target", target, "--edges", "normal", "--prefix", "none", "--format", "{p}"], env=env)
        packages = {line.split()[0] for line in tree.splitlines() if line.strip()}
        if packages != expected_packages:
            raise RuntimeError("Caller-only dependency isolation failed: " + tree)
        archive = build / target / "release/libopeniec61850_ffi.a"
        symbols = run([nm, "-g", "--defined-only", archive])
        exports = set(re.findall(r"\b(openiec61850_\w+)$", symbols, re.MULTILINE))
        # Preprocess a header-only translation unit to compare declarations with real symbols.
        header_input = build / "caller-header.c"
        header_input.write_text('#define OPENIEC61850_CALLER_ONLY\n#include "openiec61850.h"\n', encoding="utf-8")
        header = run([cc, *flags, *defines, "-E", "-P", "-I" + str(include), header_input])
        declared = set(re.findall(r"\b(openiec61850_\w+)\s*\(", header)) - {"openiec61850_panic_abort"}
        expected = EXPORTS | {name for name in declared if name.startswith(prefixes)}
        if exports != expected or declared != expected:
            raise RuntimeError("Wrong API surface/header: " + repr(exports ^ expected) + repr(declared ^ expected))
        if len(exports) != expected_exports:
            raise RuntimeError(f"API count changed for {profile}: expected {expected_exports}, got {len(exports)}")
        if FORBIDDEN.search(run([nm, "-C", "-g", archive])):
            raise RuntimeError("Allocator/std symbols in the caller-only archive")
        output = build / target / (profile + "-c-link-probe.elf")
        extra_sources = []
        if "OPENIEC61850_CALLER_MMS" in selection or "OPENIEC61850_CALLER_SERVER" in selection:
            extra_sources.append(sources / "caller_mms_profile.c")
        if "OPENIEC61850_CALLER_SERVER" in selection:
            extra_sources.append(sources / "caller_server_profile.c")
        if "OPENIEC61850_CALLER_R_SESSION" in selection:
            extra_sources.append(ROOT / "tests/interop/native_r_session.c")
        run([cc, *flags, *defines, "-std=c11", "-Os", "-ffreestanding", "-fno-builtin", "-fdata-sections", "-ffunction-sections",
             "-Wall", "-Wextra", "-Werror", "-nostdlib", "-I" + str(include), sources / "caller_profile.c",
             sources / "caller_runtime.c", *extra_sources, archive, "-Wl,--gc-sections", "-Wl,--entry=_start",
             "-Wl,-Ttext=0x08000000", "-Wl,-Tdata=0x20000000", "-lgcc", "-o", output])
        undefined = run([nm, "-u", output]).strip()
        if undefined:
            raise RuntimeError("Unresolved C-runtime requirements: " + undefined)
        demangled = run([nm, "-C", "--defined-only", output])
        if FORBIDDEN.search(demangled):
            raise RuntimeError("Allocator/std symbols in the bare-metal probe")
        for name in ("sntp_pool_create", "client_create", "server_create", "scl_engineering_create"):
            symbol = "openiec61850_" + name
            negative.write_text('#define OPENIEC61850_CALLER_ONLY\n#include "openiec61850.h"\nvoid *p = (void *)&' + symbol + ';\n', encoding="utf-8")
            refusal = subprocess.run([str(cc), *flags, *defines, "-std=c11", "-fsyntax-only", "-I" + str(include), str(negative)],
                                     cwd=ROOT, text=True, capture_output=True, errors="replace", timeout=30)
            if refusal.returncode == 0 or symbol not in refusal.stderr:
                raise RuntimeError("Caller-only header leaked a hosted owner: " + symbol)
        print(f"CALLER FFI PASS {profile} {target}: packages={len(packages)} api_exports={len(exports)} unresolved=0 allocator_std=absent link_only=true", flush=True)
        print(run([size, output]), end="", flush=True)


if __name__ == "__main__":
    main()
