"""Check a hosted C header against the shared library shipped with it."""

import argparse
import ctypes
import difflib
import os
from pathlib import Path
import re
import subprocess
import tempfile


# Pin the complete 0.0.1 header by content across independent Git histories.
BASELINE_BLOB = "2815c50412c443b2102fd5d9cb9bbcb49e1842b6"
ROOT = Path(__file__).resolve().parents[1]
SDK_MANIFEST = ROOT / "tests/abi/hosted-gnu-x64.txt"


def preprocess(cc, header, *flags):
    return subprocess.check_output(
        [cc, "-E", "-P", *flags, "-x", "c", "-include", str(header.resolve()), "-"],
        input="", text=True,
    )


def declarations(source):
    names = set(re.findall(r"\b(openiec61850_\w+)\s*\(", source))
    if "openiec61850_abi_version" not in names:
        raise SystemExit("Hosted ABI declarations are missing")
    return names


def public_types(source):
    # cbindgen emits complete records with a column-zero closing brace and
    # forward declarations, aliases and callbacks without a record body.
    types = {}
    for match in re.finditer(r"^typedef\b(?:[^;{}]*\{[^{}]*\}[^;{}]*|[^;{}]*);",
                             source, re.MULTILINE | re.DOTALL):
        definition = match[0]
        alias = re.search(r"\b(OpenIec61850\w+)\s*;$", definition)
        if alias is None:
            alias = re.search(r"\(\s*\*\s*(OpenIec61850\w+)\s*\)", definition)
        if alias is not None:
            types[alias[1]] = re.findall(r"\w+|[^\w\s]", definition)
    missing = set(re.findall(r"\}\s*(OpenIec61850\w+)\s*;", source)) - types.keys()
    if missing:
        raise SystemExit("Cannot parse public record/enum: " + ", ".join(sorted(missing)))
    return types


def check_types(baseline, current):
    previous = public_types(baseline)
    if "OpenIec61850Bytes" not in previous:
        raise SystemExit("Cannot parse baseline public types")
    actual = public_types(current)
    removed = previous.keys() - actual.keys()
    changed = {name for name in previous.keys() & actual.keys() if previous[name] != actual[name]}
    if removed or changed:
        for label, names in (("Removed baseline types", removed), ("Changed baseline types", changed)):
            if names:
                print(f"{label}: {', '.join(sorted(names))}")
        raise SystemExit("Hosted ABI baseline type check failed")
    print(f"Hosted ABI: {len(previous)} baseline type definitions match")
    return previous, actual


def record_members(types):
    records = {}
    for name, tokens in sorted(types.items()):
        if tokens[1] not in ("struct", "union") or "{" not in tokens:
            continue
        members = records[name] = []
        body = " ".join(tokens[tokens.index("{") + 1:-3])
        for field in body.split(";"):
            if not field.strip():
                continue
            callback = re.search(r"\(\s*\*\s*(\w+)\s*\)\s*\(", field)
            if callback:
                members.append(callback[1])
                continue
            for declarator in field.split(","):
                member = re.search(r"\b(\w+)\s*(?:\[.*\])?\s*$", declarator)
                if member is None:
                    raise SystemExit(f"Cannot parse layout member in {name}: {field}")
                members.append(member[1])
    return records


def check_layouts(cc, header, baseline_header, baseline_types, current_types, rust_rlib):
    def measure(work, label, include, definitions):
        records = record_members(definitions)
        constants = set(re.findall(
            r"^#define (OPENIEC61850_\w+)[ \t]+\S.*$",
            preprocess(cc, include, "-dM"), re.MULTILINE,
        ))
        if "OPENIEC61850_ABI_VERSION_1" not in constants:
            raise SystemExit("Cannot parse public constants")
        return measure_c_layouts(cc, work, label, include, records, constants), records, constants

    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        baseline = work / "openiec61850.h"
        baseline.write_bytes(baseline_header)
        previous, _, constants = measure(work, "baseline", baseline, baseline_types)
        current, records, current_constants = measure(work, "current", header.resolve(), current_types)
        if rust_rlib:
            check_rust_abi(work, rust_rlib.resolve(), records, current_constants, current)
    changed = [name for name, value in previous.items() if current.get(name) != value]
    if changed:
        for label, names in (
            ("Changed baseline C layouts", [name for name in changed if name not in constants]),
            ("Changed baseline C constants", [name for name in changed if name in constants]),
        ):
            if names:
                print(f"{label}: {', '.join(names)}")
        raise SystemExit("Hosted ABI baseline measurement check failed")
    print(f"Hosted ABI: {len(previous) - len(constants)} record layouts and field offsets match")
    print(f"Hosted ABI: {len(constants)} public constant values match")
    return current, records


def sdk_manifest(cc, header, declared, measurements, records):
    machine = subprocess.check_output([cc, "-dumpmachine"], text=True).strip()
    if not machine.startswith("x86_64-") or not ("linux-gnu" in machine or "mingw" in machine):
        raise SystemExit(f"GNU x64 SDK measurements require a supported compiler target, got {machine}")
    driver = header.resolve().with_name("openiec61850_driver.h")
    source = preprocess(cc, driver)
    driver_symbols = set(re.findall(r"\b(openiec61850_driver_\w+)\s*\(", source))
    driver_records = record_members(public_types(source))
    if not driver_symbols or "OpenIec61850DriverIo" not in driver_records:
        raise SystemExit("Cannot inspect installed driver header")
    with tempfile.TemporaryDirectory() as directory:
        driver_values = measure_c_layouts(cc, Path(directory), "driver", driver, driver_records, ())
    lines = ["# Hosted GNU x64 C ABI. Records list size, alignment and member byte offsets."]
    for label, symbols, types, values in (("ffi", declared, records, measurements),
                                          ("driver", driver_symbols, driver_records, driver_values)):
        lines.extend(f"{label} symbol {name}" for name in sorted(symbols))
        for name, fields in sorted(types.items()):
            offsets = " ".join(f"{field}={values[name + '.' + field]}" for field in fields)
            lines.append(f"{label} record {name} {values[name]} {offsets}")
    return lines, driver_symbols


def check_archive_exports(nm, archive, expected):
    # Request names only; the Rust staticlib also contains dependency and runtime objects.
    output = subprocess.check_output([nm, "-g", "--defined-only", "-j", str(archive)], text=True)
    actual = set(re.findall(r"^(openiec61850_\w+)$", output, re.MULTILINE))
    if actual != expected:
        raise SystemExit(f"{archive.name}: missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")
    print(f"{archive.name}: {len(actual)} public symbols")


def measure_c_layouts(cc, work, label, include, records, constants):
    statements = []
    for name, members in records.items():
        statements.append(
            f'printf("{name} %zu %zu\\n", sizeof({name}), _Alignof({name}));'
        )
        for field_name in members:
            statements.append(
                f'printf("{name}.{field_name} %zu\\n", offsetof({name}, {field_name}));'
            )

    statements.extend(
        f'printf("{name} %ju\\n", (uintmax_t)({name}));'
        for name in sorted(constants)
    )
    probe = work / "layout.c"
    probe.write_text(
        "#include <stddef.h>\n#include <stdio.h>\n"
        "int main(void) {\n" + "\n".join(statements) + "\nreturn 0;\n}\n",
        encoding="utf-8",
    )
    executable = work / f"{label}.exe"
    subprocess.run(
        [cc, "-std=c11", "-include", str(include), str(probe), "-o", str(executable)],
        check=True,
    )
    output = subprocess.check_output([str(executable)], text=True)
    return dict(line.split(" ", 1) for line in output.splitlines())


def check_rust_abi(work, rlib, records, constants, c_measurements):
    probe = work / "layout.rs"
    executable = work / "rust-layout.exe"
    statements = []
    # cbindgen appends an underscore to C++ keywords in this C header.
    rust_fields = {"delete_": "delete", "namespace_": "namespace"}
    class_fields = {
        "OpenIec61850ArenaRcbConfig", "OpenIec61850ArenaRcbProgress",
        "OpenIec61850ArenaReportInfo", "OpenIec61850ArenaReportConfig",
        "OpenIec61850ArenaReportRouteBinding",
    }
    for name, members in records.items():
        statements.append(f'println!("{name} {{}} {{}}", size_of::<{name}>(), align_of::<{name}>());')
        for field in members:
            rust_field = rust_fields.get(field, field)
            if field == "class_" and name in class_fields:
                rust_field = "class"
            statements.append(f'println!("{name}.{field} {{}}", offset_of!({name}, r#{rust_field}));')
    statements.extend(f'println!("{name} {{}}", {name} as u64);' for name in sorted(constants))
    probe.write_text(
        "use openiec61850_ffi::*;\nuse std::mem::{align_of, offset_of, size_of};\n"
        "fn main() {\n" + "\n".join(statements) + "\n}\n",
        encoding="utf-8",
    )
    # Cargo can put intermediate libraries in per-package directories.
    # A response file keeps the dependency search path within Windows limits.
    directories = {rlib.parent / "deps"}
    for pattern in ("*.rlib", "*.dll", "*.so", "*.dylib"):
        directories.update(p.parent for p in rlib.parent.rglob(pattern))
    paths = work / "dependencies.rsp"
    paths.write_text("".join(f"-Ldependency={p}\n" for p in sorted(directories)), encoding="utf-8")
    subprocess.run(
        ["rustc", "--edition=2024", "-C", "panic=abort", "--extern", f"openiec61850_ffi={rlib}",
         f"@{paths}", str(probe), "-o", str(executable)],
        check=True,
    )
    output = subprocess.check_output([str(executable)], text=True)
    rust_measurements = dict(line.split(" ", 1) for line in output.splitlines())
    changed = [name for name, value in c_measurements.items() if rust_measurements.get(name) != value]
    if changed:
        raise SystemExit("Rust/C layout or constant mismatch: " + ", ".join(changed))
    print(f"Hosted ABI: Rust and C agree on {len(c_measurements) - len(constants)} "
          f"layout measurements and {len(constants)} constants")


def prototypes(source, names):
    # The generated C header uses ordinary prototypes with named callback types.
    # Require a match for every baseline symbol so new syntax cannot silently
    # drop functions from the compatibility check.
    definitions = {
        match[1]: match[0]
        for match in re.finditer(
            r"^[ \t]*[\w* \t]+?\b(openiec61850_\w+)\s*\([^;{}]*\);",
            source, re.MULTILINE,
        )
    }
    missing = names - definitions.keys()
    if missing:
        raise SystemExit("Cannot parse public prototypes: " + ", ".join(sorted(missing)))
    return "\n".join(definitions[name] for name in sorted(names)) + "\n"


def check_prototypes(cc, header, baseline, names):
    result = subprocess.run(
        # In C11, an empty parameter list otherwise permits an unspecified
        # signature and can hide a change to a previously checked prototype.
        [cc, "-std=c11", "-Werror=strict-prototypes", "-fsyntax-only", "-x", "c",
         "-include", str(header.resolve()), "-"],
        input=prototypes(baseline, names), text=True,
    )
    if result.returncode:
        raise SystemExit("Hosted ABI baseline prototype check failed")
    print(f"Hosted ABI: {len(names)} baseline prototypes are compatible")


def check_cpp_linkage(cxx, header, source, names):
    result = subprocess.run(
        [cxx, "-std=c++11", "-pedantic-errors", "-fsyntax-only", "-x", "c++",
         "-include", str(header.resolve()), "-"],
        input='extern "C" {\n' + prototypes(source, names) + "}\n", text=True,
    )
    if result.returncode:
        raise SystemExit("Hosted ABI C++ header or C linkage check failed")
    print(f"Hosted ABI: {len(names)} public functions retain C linkage in C++")


def pe_exports(objdump, library):
    output = subprocess.check_output([objdump, "-p", str(library)], text=True)
    table = re.search(
        r"^\[Ordinal/Name Pointer\] Table[^\n]*\n((?:[^\n]+\n)+)",
        output, re.MULTILINE,
    )
    if table is None:
        raise SystemExit(f"Cannot read the PE export name table in {library}")
    return set(re.findall(
        r"^[ \t]*\[[ \t]*\d+\][ \t]+(?:\+base\[[ \t]*\d+\][ \t]+[\da-fA-F]+[ \t]+)?"
        r"(openiec61850_\w+)[ \t]*$",
        table[1], re.MULTILINE,
    ))


def macho_exports(nm, library):
    output = subprocess.check_output([nm, "-g", "-U", "-j", str(library)], text=True)
    # Mach-O prefixes externally visible C identifiers with one underscore.
    return set(re.findall(r"^_(openiec61850_\w+)$", output, re.MULTILINE))


def check_guide(cc, header, library, source, declared):
    guide = (ROOT / "docs/USER_GUIDE.md").read_text(encoding="utf-8")
    tokens = set(re.findall(r"\b(?:openiec61850_|OpenIec61850)\w+\b", guide))
    types = public_types(source)
    crates = {p.parent.name.replace("-", "_") for p in (ROOT / "crates").glob("*/Cargo.toml")}
    # Static model generators emit application-specific C names outside the shared library.
    generators = ROOT / "crates/openiec61850-server/src/fixed_model/static_process"
    generated = set()
    for path in generators.rglob("*.rs"):
        if "tests" not in path.parts and path.stem != "tests":
            generated.update(re.findall(r"\bopeniec61850_(?:static_\w+|branch_access_policy)\b",
                                        path.read_text(encoding="utf-8")))
    caller = declarations(preprocess(cc, header, "-DOPENIEC61850_CALLER_ONLY"))
    functions = declared | caller  # Includes the application-supplied bare-metal panic hook.
    unknown = sorted(name for name in tokens - functions - types.keys() - crates - generated
                     if not (name.endswith("_") and any(s.startswith(name) for s in functions)))
    if unknown:
        raise SystemExit("Unknown C names in user guide: " + ", ".join(unknown))

    section = guide.split("### Inspecting the hosted C defaults\n", 1)[1]
    section = re.split(r"^#{1,6} ", section, maxsplit=1, flags=re.MULTILINE)[0]
    example, = re.findall(r"^```c\n(.*?)^```$", section, re.MULTILINE | re.DOTALL)
    expected, = re.findall(r"^```text\n(.*?)^```$", section, re.MULTILINE | re.DOTALL)
    constructors = {name for name in declared if name.endswith("_default")}
    if constructors != set(re.findall(r"\b(openiec61850_\w+_default)\(", example)):
        raise SystemExit("Guide must exercise every public default constructor")
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        program = work / "guide-defaults.c"
        program.write_text(example, encoding="utf-8")
        executable = work / "guide-defaults.exe"
        subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                        "-I", str(header.resolve().parent), str(program), str(library.resolve()),
                        "-o", str(executable)], check=True)
        env = os.environ.copy()
        for key in ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
            env[key] = os.pathsep.join(filter(None, (str(library.resolve().parent), env.get(key))))
        observed = subprocess.check_output([str(executable)], env=env, text=True)
    if observed != expected:
        raise SystemExit(f"Guide defaults differ:\nexpected:\n{expected}observed:\n{observed}")
    print(f"Guide: {len(tokens)} C names, crate names and prefixes checked; "
          f"{len(constructors)} default constructors match documented output")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("header", type=Path)
    parser.add_argument("library", type=Path)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--cxx", default="c++", help="C++ compiler for the baseline check")
    export_tools = parser.add_mutually_exclusive_group()
    export_tools.add_argument("--elf-nm", help="Also reject extra API exports using this ELF nm")
    export_tools.add_argument("--macho-nm", help="Also reject extra API exports using this Mach-O nm")
    export_tools.add_argument("--pe-objdump", help="Also reject extra API exports using this PE objdump")
    parser.add_argument("--check-baseline", action="store_true",
                        help="Check symbols, prototypes, types and native C layouts against ABI-1")
    parser.add_argument("--rust-rlib", type=Path, help="Compare C layouts and constants with this Rust build")
    parser.add_argument("--check-guide", action="store_true", help="Audit handbook C names and run its defaults example")
    parser.add_argument("--gnu-x64-sdk-nm", metavar="NM", help="Check the installed SDK against the frozen GNU x64 manifest, including both archives")
    args = parser.parse_args()
    if args.rust_rlib and not args.check_baseline:
        parser.error("--rust-rlib requires --check-baseline")
    if args.gnu_x64_sdk_nm and not (args.check_baseline and (args.pe_objdump or args.elf_nm)):
        parser.error("--gnu-x64-sdk-nm requires --check-baseline and PE or ELF export inspection")

    current = preprocess(args.cc, args.header)
    declared = declarations(current)
    removed = set()
    if args.check_baseline:
        baseline_header = subprocess.check_output(
            ["git", "cat-file", "blob", BASELINE_BLOB], cwd=ROOT,
        )
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory) / "openiec61850.h"
            baseline.write_bytes(baseline_header)
            baseline_source = preprocess(args.cc, baseline)
        previous = declarations(baseline_source)
        removed = previous - declared
        print(f"Hosted ABI baseline {BASELINE_BLOB[:12]}: {len(previous)} declarations")

    if os.name == "nt" and os.environ.get("LIBPCAP_LIBDIR"):
        with os.add_dll_directory(os.environ["LIBPCAP_LIBDIR"]):
            library = ctypes.CDLL(str(args.library.resolve()))
    else:
        library = ctypes.CDLL(str(args.library.resolve()))
    missing = {name for name in declared if not hasattr(library, name)}
    exported = declared
    if args.elf_nm:
        symbols = subprocess.check_output(
            [args.elf_nm, "-D", "--defined-only", "--format=posix", str(args.library)],
            text=True,
        )
        exported = set(re.findall(r"^(openiec61850_\w+)(?:@\S+)?\s", symbols, re.MULTILINE))
    elif args.pe_objdump:
        exported = pe_exports(args.pe_objdump, args.library)
    elif args.macho_nm:
        exported = macho_exports(args.macho_nm, args.library)
    missing.update(declared - exported)
    extra = exported - declared
    if removed or missing or extra:
        for label, names in (("Removed baseline declarations", removed),
                             ("Missing exports", missing), ("Undeclared exports", extra)):
            if names:
                print(f"{label}: {', '.join(sorted(names))}")
        return 1
    if args.check_baseline:
        check_prototypes(args.cc, args.header, baseline_source, previous)
        check_cpp_linkage(args.cxx, args.header, current, declared)
        baseline_types, current_types = check_types(baseline_source, current)
        values, records = check_layouts(args.cc, args.header, baseline_header, baseline_types,
                                       current_types, args.rust_rlib)
        if args.gnu_x64_sdk_nm:
            actual, driver_symbols = sdk_manifest(args.cc, args.header, declared, values, records)
            expected = SDK_MANIFEST.read_text(encoding="utf-8").splitlines()
            if actual != expected:
                raise SystemExit("\n".join(difflib.unified_diff(expected, actual, "frozen", "installed", lineterm="")))
            libdir = args.header.resolve().parent.parent / "lib"
            check_archive_exports(args.gnu_x64_sdk_nm, libdir / "libopeniec61850_ffi.a", declared)
            check_archive_exports(args.gnu_x64_sdk_nm, libdir / "libopeniec61850_driver.a", driver_symbols)
            print(f"Frozen GNU x64 SDK: {len(actual) - 1} symbols and records match")
    if args.check_guide:
        check_guide(args.cc, args.header, args.library, current, declared)
    print(f"Hosted C ABI: {len(declared)} declarations resolve in {args.library.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
