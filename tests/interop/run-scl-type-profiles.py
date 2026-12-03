"""Run the complete Rust SCL type-profile suite against pinned Git objects."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = "664aa00b447292afdf86330745df1b25328aa98f"
ABB_MIRROR = "83dbee28481d07b2796948b9570ff30a4881ccb9"
WTUR = "examples/server_example_61400_25/wtur.cid"
DGEN = "examples/server_example_simple/sampleModel_with_dataset.cid"
MODELS = (
    WTUR, DGEN,
    "examples/server_example_deadband/cid_example_deadband.cid",
    "examples/server_example_substitution/substitution_example.cid",
    "examples/server_example_service_tracking/simpleIO_ltrk_tests.icd",
    "examples/server_example_setting_groups/sg_demo.cid",
    "tools/model_generator/inverter3ph.icd",
    "tools/model_generator/inverter_with_report.icd",
)
VENDOR_FILES = {
    "REF615": "MNSREF615_1.cid",
    "REF620": "ZS1REF620A1.cid",
    "REF630": "Zx0REF630A1.cid",
    "REX640": "ZX2REX640A1.cid",
}


def extract(repo, commit, names, destination):
    for name in names:
        contents = subprocess.check_output(
            ["git", "--no-replace-objects", "-C", repo, "cat-file", "blob", f"{commit}:{name}"]
        )
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, default=ROOT / ".standards/upstream/libiec61850")
    parser.add_argument("--vendor", type=Path, default=ROOT / ".standards/go-iec61850")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="openiec-scl-") as directory:
        staged = Path(directory)
        extract(args.upstream, UPSTREAM, MODELS, staged)
        abb = "scl/testdata/abb"
        extract(args.vendor, ABB_MIRROR, (f"{abb}/{n}" for n in VENDOR_FILES.values()), staged)
        env = os.environ.copy()
        env["OPENIEC61850_UPSTREAM_EXAMPLES"] = str(staged / "examples")
        env["OPENIEC61850_UPSTREAM_WTUR"] = str(staged / WTUR)
        env["OPENIEC61850_UPSTREAM_DGEN"] = str(staged / DGEN)
        for model, name in VENDOR_FILES.items():
            env[f"OPENIEC61850_{model}_CID"] = str(staged / abb / name)
        print(f"libiec61850 {UPSTREAM}; vendor fixtures {ABB_MIRROR}", flush=True)
        subprocess.run(["cargo", "test", "--locked", "-p", "openiec61850-scl",
                        "--test", "type_profiles", "--test", "engineering_work",
                        "--", "--include-ignored"],
                       cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
