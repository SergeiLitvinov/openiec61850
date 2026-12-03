"""Exercise the generated release models and record their source checksums."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


FIXTURES = {
    "crates/openiec61850-server/examples/fixtures/demo.icd":
        ("2.0", b"openiec61850-loopback-demo\n1\nDemoIED/LD0/LLN0\nSCL\n"),
    "crates/openiec61850-scl/tests/fixtures/v1/ed2_2.cid":
        ("2.2", b"openiec61850-authored-v1\n1\nTestIED/LD0/LLN0\nSCL\n"),
}

C_PROBE = b"""
#include <stdio.h>
int main(void) {
    if (openiec61850_logical_node_count == 0 ||
        !openiec61850_logical_nodes[0].is_ln0 ||
        openiec61850_scl_elements[0].parent != (size_t)-1)
        return 1;
    const openiec61850_logical_node *node = &openiec61850_logical_nodes[0];
    printf("%s\\n%zu\\n%s/%s/%s\\n%s\\n", openiec61850_scl_header_id,
           openiec61850_logical_node_count, node->ied, node->ld_inst, node->ln_class,
           openiec61850_scl_elements[0].name);
    return 0;
}
"""

RUST_PROBE = b"""
fn main() {
    let node = &LOGICAL_NODES[0];
    assert!(node.is_ln0);
    assert_eq!(SCL_ELEMENTS[0].parent, None);
    println!("{SCL_HEADER_ID}\\n{}\\n{}/{}/{}\\n{}", LOGICAL_NODES.len(),
             node.ied, node.ld_inst, node.class, SCL_ELEMENTS[0].name);
}
"""


def model_digests(generator, directory):
    digests = {}
    executable = directory / ("model-probe.exe" if os.name == "nt" else "model-probe")
    for fixture, (edition, expected) in FIXTURES.items():
        digests[fixture] = {}
        for language, extension in (("c", "c"), ("rust", "rs")):
            result = subprocess.run(
                [generator, language, "--input", fixture, "--edition", edition],
                stdout=subprocess.PIPE,
                check=True,
            )
            if not result.stdout.strip():
                raise SystemExit(f"Empty generated {language} model: {fixture}")
            source = directory / f"model.{extension}"
            if language == "c":
                source.write_bytes(result.stdout + C_PROBE)
                command = [os.environ.get("CC", "cc"), "-std=c11", "-pedantic-errors",
                           source, "-o", executable]
            else:
                source.write_bytes(result.stdout + RUST_PROBE)
                command = ["rustc", "--edition=2024", source, "-o", executable]
            subprocess.run(command, check=True)
            observed = subprocess.check_output([executable]).replace(b"\r\n", b"\n")
            if observed != expected:
                raise SystemExit(f"Unexpected generated {language} model contents: {fixture}: {observed!r}")
            digests[fixture][language] = hashlib.sha256(result.stdout).hexdigest()
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generator", type=Path)
    args = parser.parse_args()
    generator = args.generator.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="release-scl-") as scratch:
        digests = model_digests(generator, Path(scratch))
    print(json.dumps(digests, sort_keys=True))


if __name__ == "__main__":
    main()
