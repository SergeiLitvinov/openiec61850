"""Materialize a detached local revision without a Git transport or shell."""
from pathlib import Path
import subprocess


def checkout(root, destination, revision):
    """Use a fresh index and borrow only objects from the source repository."""
    def git(directory, *args):
        return subprocess.check_output(["git", "-C", directory, *args], text=True).strip()

    objects = git(root, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    fmt = git(root, "rev-parse", "--show-object-format")
    destination = Path(destination)
    destination.mkdir()
    git(destination, "init", "-q", "--template=", "--object-format=" + fmt)
    alternates = destination / ".git/objects/info/alternates"
    alternates.write_text(Path(objects).as_posix() + "\n", encoding="utf-8", newline="\n")
    git(destination, "-c", "core.autocrlf=false", "checkout", "-q", "--detach", revision)
    if git(destination, "rev-parse", "HEAD") != revision:
        raise ValueError("Unexpected release checkout revision")
