"""Check authored SCL and optional vendor exports against supplied external XSD sets."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
EDITIONS = {"1": "1", "2.0": "2_0", "2.1": "2_1", "2.2": "2_2"}
MANIFEST_EDITIONS = {edition: f"Edition{suffix}" for edition, suffix in EDITIONS.items()}
DOCUMENT_KINDS = ("icd", "cid", "scd", "iid", "sed")


def vendor_export(value):
    selection, separator, filename = value.partition("=")
    edition, colon, kind = selection.partition(":")
    if not separator or not colon or edition not in EDITIONS or kind not in DOCUMENT_KINDS:
        raise argparse.ArgumentTypeError("expected EDITION:KIND=FILE")
    try:
        document = Path(filename).resolve(strict=True)
    except OSError as error:
        raise argparse.ArgumentTypeError(f"unavailable SCL export: {filename}") from error
    if not document.is_file():
        raise argparse.ArgumentTypeError(f"SCL export must be a regular file: {filename}")
    return edition, kind, document


def invoke(command, *, env=None, timeout=180):
    return subprocess.run(command, cwd=ROOT, env=env, capture_output=True,
                          text=True, errors="replace", timeout=timeout, creationflags=FLAGS)


def run(command, *, env=None, timeout=180):
    result = invoke(command, env=env, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command}\n"
                           f"{result.stdout[-8000:]}\n{result.stderr[-8000:]}")
    return result.stdout


def check_manifest(manifest, document, edition, kind, bundle):
    fields = {}
    schemas = {}
    for line in manifest.splitlines():
        key, separator, value = line.partition("=")
        if not separator or (key != "xsd_sha256" and key in fields):
            raise RuntimeError(f"malformed XSD manifest for {document}: {line}")
        if key == "xsd_sha256":
            digest, space, name = value.partition(" ")
            if (not space or not name or name in schemas or len(digest) != 64
                    or any(char not in "0123456789abcdef" for char in digest)):
                raise RuntimeError(f"invalid schema digest record for {document}: {line}")
            schemas[name] = digest
        else:
            fields[key] = value
    expected = {
        "format": "openiec61850-scl-manifest-v1",
        "edition": MANIFEST_EDITIONS[edition],
        "kind": kind.capitalize(),
        "input_sha256": hashlib.sha256(document.read_bytes()).hexdigest(),
        "xsd_validated": "true",
    }
    for key, value in expected.items():
        if fields.get(key) != value:
            raise RuntimeError(f"unexpected {key} in XSD manifest for {document}: {fields.get(key)!r}")
    expected_schemas = {
        schema.name: hashlib.sha256(schema.read_bytes()).hexdigest()
        for schema in bundle.iterdir() if schema.is_file() and schema.suffix == ".xsd"
    }
    if "SCL.xsd" not in expected_schemas or schemas != expected_schemas:
        missing = sorted(expected_schemas.keys() - schemas.keys())
        extra = sorted(schemas.keys() - expected_schemas.keys())
        changed = sorted(name for name in schemas.keys() & expected_schemas.keys()
                         if schemas[name] != expected_schemas[name])
        raise RuntimeError(f"XSD manifest differs for {document}: "
                           f"missing={missing}, extra={extra}, changed={changed}")


def validate_document(executable, validator, bundle, edition, kind, document):
    manifest = run([str(executable), "manifest", "--input", str(document),
                    "--edition", edition, "--kind", kind,
                    "--xsd-bundle", str(bundle), "--xmllint", str(validator)], timeout=30)
    check_manifest(manifest, document, edition, kind, bundle)
    return manifest


def check_schema_rejection(executable, validator, bundle, edition, document, scratch):
    original = document.read_bytes()
    probe = b"openiecInvalidAttribute"
    assert original.count(b"<Header ") == 1 and probe not in original
    invalid = scratch / document.name
    invalid.write_bytes(original.replace(b"<Header ", b'<Header ' + probe + b'="unexpected" ', 1))
    command = [str(executable), "manifest", "--input", str(invalid),
               "--edition", edition, "--kind", "scd"]
    # The negative fixture must pass the internal profile so that the failure
    # below demonstrates external XSD rejection rather than a parser failure.
    manifest = run(command, timeout=30)
    if "xsd_validated=false\n" not in manifest:
        raise RuntimeError(f"internal control did not pass without XSD: {document}")
    result = invoke(command + ["--xsd-bundle", str(bundle), "--xmllint", str(validator)], timeout=30)
    if (result.returncode == 0 or result.stdout.strip() or
            "SCL failed XSD validation" not in result.stderr or probe.decode("ascii") not in result.stderr):
        raise RuntimeError(f"missing expected XSD rejection for {document}: "
                           f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}")
    print(f"PASS external XSD rejected undeclared Header attribute: {document.name}", flush=True)
    for action in ("rust", "c"):
        destination = scratch / f"rejected.{action}"
        previous = b"previous generated output\n"
        destination.write_bytes(previous)
        # The tiny quota also proves that external validation precedes emission.
        generated = invoke(
            [str(executable), action, *command[2:], "--xsd-bundle", str(bundle),
             "--xmllint", str(validator), "--max-output-bytes", "8",
             "--output", str(destination)], timeout=30)
        if (generated.returncode == 0 or generated.stdout or
                "SCL failed XSD validation" not in generated.stderr or
                probe.decode("ascii") not in generated.stderr or
                destination.read_bytes() != previous):
            raise RuntimeError(f"{action} generation did not preserve the destination on XSD refusal: "
                               f"{generated.stderr[-2000:]}")


def check_generated_output(executable, validator, bundle, edition, kind, document, scratch):
    digests = {}
    for action in ("rust", "c"):
        baseline = scratch / f"baseline.{action}"
        checked = scratch / f"validated.{action}"
        command = [str(executable), action, "--input", str(document), "--edition", edition,
                   "--kind", kind]
        run(command + ["--output", str(baseline)], timeout=30)
        validated = command + ["--xsd-bundle", str(bundle), "--xmllint", str(validator),
                               "--output", str(checked)]
        size = document.stat().st_size
        run(validated + ["--max-input-bytes", str(size)], timeout=30)
        expected = baseline.read_bytes()
        if not expected or checked.read_bytes() != expected:
            raise RuntimeError(f"{action} output changed after external XSD acceptance: {document}")
        result = invoke(validated + ["--max-input-bytes", str(size - 1)], timeout=30)
        if (result.returncode == 0 or result.stdout or
                "input size limit exceeded" not in result.stderr or
                checked.read_bytes() != expected):
            raise RuntimeError(f"{action} failed to preserve output on oversized input: "
                               f"{document}: {result.stderr[-2000:]}")
        digests[action] = hashlib.sha256(expected).hexdigest()
    return digests


def check_wrong_editions(executable, validator, bundles, corpus, scratch):
    previous = b"previous generated output\n"
    for edition, prefix in EDITIONS.items():
        document = corpus / f"ed{prefix}.scd"
        for schema_edition, bundle in bundles.items():
            if schema_edition == edition:
                continue
            for action in ("rust", "c"):
                destination = scratch / f"wrong-edition.{action}"
                destination.write_bytes(previous)
                result = invoke(
                    [str(executable), action, "--input", str(document), "--edition", edition,
                     "--xsd-bundle", str(bundle), "--xmllint", str(validator),
                     "--max-output-bytes", "8", "--output", str(destination)], timeout=30)
                if (result.returncode == 0 or result.stdout or
                        "SCL.xsd is not schema version" not in result.stderr or
                        destination.read_bytes() != previous):
                    raise RuntimeError(f"{action}: expected XSD edition refusal for {document.name} "
                                       f"against {schema_edition}: {result.stderr[-2000:]}")
    print("PASS Rust/C generation: 24 cross-edition XSD refusals preserve the destination", flush=True)


def check_malformed_input(executable, validator, bundle, edition, document, scratch):
    original = document.read_bytes()
    malformed = scratch / "malformed.scd"
    closing = original.rfind(b"</SCL>")
    if closing < 0:
        raise RuntimeError(f"missing root end tag in test fixture: {document}")
    malformed.write_bytes(original[:closing] + b"</SCLBroken>" + original[closing + len(b"</SCL>"):])
    for action in ("rust", "c"):
        destination = scratch / f"malformed.{action}"
        previous = b"previous generated output\n"
        destination.write_bytes(previous)
        result = invoke(
            [str(executable), action, "--input", str(malformed), "--edition", edition,
             "--xsd-bundle", str(bundle), "--xmllint", str(validator),
             "--output", str(destination)], timeout=30)
        if (result.returncode == 0 or result.stdout or
                "mismatched end tag" not in result.stderr or
                destination.read_bytes() != previous):
            raise RuntimeError(f"{action}: expected XML refusal for {document.name}: "
                               f"{result.stderr[-2000:]}")


def check_broken_bundle(executable, validator, document, scratch):
    bundle = scratch / "broken-schema"
    bundle.mkdir()
    namespace = "http://www.iec.ch/61850/2003/SCL"
    missing = bundle / "missing.xsd"
    schema = bundle / "SCL.xsd"
    schema.write_text(
        '<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" version="2007C5" '
        f'targetNamespace="{namespace}"><xs:include schemaLocation="missing.xsd"/></xs:schema>',
        encoding="utf-8",
    )
    replacement = scratch / "replacement.xsd"
    replacement.write_text(
        '<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" '
        f'targetNamespace="{namespace}"><xs:element name="SCL" type="xs:anyType"/></xs:schema>',
        encoding="utf-8",
    )
    catalog = scratch / "catalog.xml"
    catalog.write_text(
        '<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">'
        f'<uri name="{missing.as_uri()}" uri="{replacement.as_uri()}"/>'
        f'<system systemId="{missing.as_uri()}" uri="{replacement.as_uri()}"/>'
        f'<system systemId="{missing.as_posix()}" uri="{replacement.as_uri()}"/></catalog>',
        encoding="utf-8",
    )
    env = dict(os.environ, XML_CATALOG_FILES=catalog.as_uri())
    # Prove the catalog could make this broken package validate if enabled.
    run([str(validator), "--nonet", "--noout", "--schema", str(schema), str(document)],
        env=env, timeout=30)
    result = invoke([str(executable), "manifest", "--input", str(document),
                     "--edition", "2.2", "--kind", "scd",
                     "--xsd-bundle", str(bundle), "--xmllint", str(validator)],
                    env=env, timeout=30)
    if (result.returncode == 0 or result.stdout.strip() or
            "XSD validator failed (exit Some(5)" not in result.stderr):
        raise RuntimeError(f"missing expected XSD compilation failure: {result.stderr[-2000:]}")
    print("PASS broken XSD package fails despite an environment catalog override", flush=True)
    schema.write_text(schema.read_text(encoding="utf-8").replace(
        'schemaLocation="missing.xsd"', 'schemaLocation="../replacement.xsd"'),
        encoding="utf-8")
    escaped = invoke([str(executable), "manifest", "--input", str(document),
                      "--edition", "2.2", "--kind", "scd",
                      "--xsd-bundle", str(bundle), "--xmllint", str(validator)], timeout=30)
    if escaped.returncode == 0 or "schema reference escapes bundle" not in escaped.stderr:
        raise RuntimeError(f"schema outside the bundle was not refused: {escaped.stderr[-2000:]}")
    print("PASS existing XSD outside the hashed bundle is refused", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xmllint", type=Path, required=True)
    parser.add_argument("--bundle", action="append", required=True,
                        help="EDITION=DIRECTORY; supply 1, 2.0, 2.1 and 2.2 exactly once")
    parser.add_argument("--vendor-export", action="append", type=vendor_export, default=[],
                        metavar="EDITION:KIND=FILE",
                        help="Validate an authorized local export (repeatable)")
    args = parser.parse_args()
    if len({document for _, _, document in args.vendor_export}) != len(args.vendor_export):
        parser.error("each vendor export path must be supplied only once")
    bundles = {}
    for value in args.bundle:
        edition, separator, directory = value.partition("=")
        if not separator or edition not in EDITIONS or edition in bundles:
            parser.error("each --bundle must have a unique supported EDITION=DIRECTORY")
        bundles[edition] = Path(directory).resolve(strict=True)
    if bundles.keys() != EDITIONS.keys():
        parser.error("all four external editions are required; partial matrices are not success")
    validator = args.xmllint.resolve(strict=True)
    print(f"VALIDATOR {validator} SHA256 {hashlib.sha256(validator.read_bytes()).hexdigest()}", flush=True)
    run(["cargo", "build", "--locked", "-p", "openiec61850-scl", "--bin", "scl-tool"])
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    executable = target / "debug" / ("scl-tool.exe" if os.name == "nt" else "scl-tool")
    print(f"SCL-TOOL SHA256 {hashlib.sha256(executable.read_bytes()).hexdigest()}", flush=True)
    corpus = ROOT / "crates/openiec61850-scl/tests/fixtures/v1"
    for edition, prefix in EDITIONS.items():
        for kind in DOCUMENT_KINDS:
            document = corpus / f"ed{prefix}.{kind}"
            # The original CLI checks the semantic profile, exact edition marker, external XSD,
            # schema/input stability and emits input plus complete schema-file hashes. No schema
            # source or third-party example is copied into project fixtures or generated output.
            manifest = validate_document(executable, validator, bundles[edition],
                                         edition, kind, document)
            print(f"PASS authored XSD corpus: {document.name}\n{manifest}", end="", flush=True)
    with tempfile.TemporaryDirectory(prefix="openiec-xsd-") as directory:
        scratch = Path(directory)
        for index, (edition, kind, document) in enumerate(args.vendor_export, start=1):
            manifest = validate_document(executable, validator, bundles[edition],
                                         edition, kind, document)
            digests = check_generated_output(executable, validator, bundles[edition],
                                             edition, kind, document, scratch)
            check_manifest(manifest, document, edition, kind, bundles[edition])
            print(f"PASS external export {index}: XSD and Rust/C generation\n{manifest}"
                  f"generated_rust_sha256={digests['rust']}\n"
                  f"generated_c_sha256={digests['c']}\n",
                  end="", flush=True)
        for edition, prefix in EDITIONS.items():
            for kind in DOCUMENT_KINDS:
                check_generated_output(executable, validator, bundles[edition], edition, kind,
                                       corpus / f"ed{prefix}.{kind}", scratch)
            check_schema_rejection(executable, validator, bundles[edition], edition,
                                   corpus / f"ed{prefix}.scd", scratch)
            check_malformed_input(executable, validator, bundles[edition], edition,
                                  corpus / f"ed{prefix}.scd", scratch)
        check_wrong_editions(executable, validator, bundles, corpus, scratch)
        check_broken_bundle(executable, validator, corpus / "ed2_2.scd", scratch)
    environment = dict(os.environ, OPENIEC61850_XMLLINT=str(validator),
                       OPENIEC61850_EXCHANGE_XSD=str(bundles["2.1"] / "SCL.xsd"),
                       OPENIEC61850_XSD_BUNDLE=str(bundles["2.2"]),
                       OPENIEC61850_XSD_DOCUMENT=str(corpus / "ed2_2.scd"))
    result = run(["cargo", "test", "--locked", "-p", "openiec61850-scl", "--test",
                  "xsd_external", "--", "--ignored"], env=environment)
    if "1 passed; 0 failed; 0 ignored" not in result:
        raise RuntimeError(f"external Rust backend test did not run: {result}")
    run(["cargo", "test", "--locked", "-p", "openiec61850-scl", "--test",
         "engineering_exchange", "--", "--include-ignored"], env=environment)
    print("PASS external Rust XSD backend; 20 positive and 4 negative cases / 4 editions", flush=True)
    print("PASS Rust/C generation: 40 validated outputs and 8 atomic XSD refusals", flush=True)
    print("PASS Rust/C generation: 40 exact input limits and 40 one-byte oversize refusals", flush=True)
    print("PASS Rust/C generation: 8 malformed XML refusals preserve the destination", flush=True)


if __name__ == "__main__":
    main()
