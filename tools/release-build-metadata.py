"""Write unsigned build metadata from candidate inputs and the current CI run, if any."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def metadata(binary, models, commit, target, epoch, tag="", tag_object=""):
    with binary.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(commit=commit, ref=tag or "snapshot", tag_object=tag_object, target=target,
                features="all", rustc=subprocess.check_output(["rustc", "-vV"], text=True).strip(),
                workflow=os.getenv("GITHUB_WORKFLOW", ""), workflow_sha=os.getenv("GITHUB_WORKFLOW_SHA", ""),
                run_id=os.getenv("GITHUB_RUN_ID", ""), run_attempt=os.getenv("GITHUB_RUN_ATTEMPT", ""),
                source_date_epoch=epoch, binary_sha256=sha, scl_model_digests=json.loads(models.read_bytes()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("models", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    doc = metadata(args.binary, args.models, os.environ["RELEASE_COMMIT"], os.environ["RELEASE_TARGET"],
                   os.environ["SOURCE_DATE_EPOCH"], os.getenv("RELEASE_TAG", ""), os.getenv("RELEASE_TAG_OBJECT", ""))
    args.output.write_bytes((json.dumps(doc, indent=2) + "\n").encode())
