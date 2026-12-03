"""Package release documentation from the exact candidate Git commit."""

import argparse
from pathlib import Path
import posixpath
import re
import subprocess
from urllib.parse import quote, unquote, urlsplit


SDK_DOCUMENTS = ("README.md", "SECURITY.md", "docs/DEVELOPMENT.md", "docs/USER_GUIDE.md")
INLINE_LINK = re.compile(r'(\]\()(<[^>\n]+>|[^\s)]+)(?=[ \t]*(?:\)|["\']))')
REFERENCE_LINK = re.compile(r"^( {0,3}\[[^\]\n]+\]:[ \t]*)(<[^>\n]+>|\S+)")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def git(*args):
    return subprocess.check_output(["git", *args])


def tracked_paths(commit):
    tracked = {}
    for row in git("ls-tree", "-rtz", commit).split(b"\0"):
        if row:
            header, path = row.decode("utf-8").split("\t", 1)
            mode, kind, oid = header.split()
            if mode in {"100644", "100755", "040000"}:
                tracked[path] = (kind, oid)
    return tracked


def pin_links(document, text, tracked, base, commit):
    if document == "README.md" and "docs/theme/favicon.svg" in tracked:
        raw = base.replace("https://github.com/", "https://raw.githubusercontent.com/")
        text = text.replace('src="docs/theme/favicon.svg"', f'src="{raw}/{commit}/docs/theme/favicon.svg"')
    def pin(match):
        target = match[2]
        url = urlsplit(target.removeprefix("<").removesuffix(">"))
        if url.scheme or url.netloc or not url.path:
            return match[0]
        path = posixpath.normpath(posixpath.join(posixpath.dirname(document), unquote(url.path)))
        if path not in tracked:
            raise ValueError(f"{document}: link target absent from {commit}: {url.path!r}")
        kind, _ = tracked[path]
        suffix = (f"?{url.query}" if url.query else "") + (f"#{url.fragment}" if url.fragment else "")
        return f"{match[1]}{base}/{kind}/{commit}/{quote(path)}{suffix}"

    fence = None
    output = []
    for line in text.splitlines(keepends=True):
        marker = FENCE.match(line)
        if fence is not None:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
        elif marker:
            fence = marker[1]
        else:
            line = INLINE_LINK.sub(pin, REFERENCE_LINK.sub(pin, line))
        output.append(line)
    return "".join(output)


def prepare_docs(commit, repository, sdk, notes, tag, check=False):
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or git("cat-file", "-t", commit).strip() != b"commit":
        raise ValueError("Expected the full candidate commit SHA")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Expected a GitHub owner/repository name")
    if tag and not re.fullmatch(r"v[0-9][0-9A-Za-z.+-]*", tag):
        raise ValueError("Invalid release tag")
    base = f"https://github.com/{repository}"
    tracked = tracked_paths(commit)
    documents = {name: sdk / name for name in SDK_DOCUMENTS}
    if tag:
        documents[f"release-notes/{tag}.md"] = notes

    rendered = {}
    for name, destination in documents.items():
        entry = tracked.get(name)
        if entry is None or entry[0] != "blob":
            raise ValueError(f"Release document absent from {commit}: {name}")
        text = git("cat-file", "blob", entry[1]).decode("utf-8").replace("\r\n", "\n")
        rendered[destination] = pin_links(name, text, tracked, base, commit)
    for destination, text in rendered.items():
        expected = text.encode("utf-8")
        if check:
            if not destination.is_file():
                raise ValueError(f"Missing release document: {destination}")
            if destination.read_bytes() != expected:
                raise ValueError(f"Release document differs from {commit}: {destination}")
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(expected)
    if check:
        print(f"Verified {len(rendered)} release documents against {commit}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit")
    parser.add_argument("repository")
    parser.add_argument("sdk", type=Path)
    parser.add_argument("notes", type=Path)
    parser.add_argument("--tag", default="")
    parser.add_argument("--check", action="store_true",
                        help="Verify the exact installed document bytes without modifying the package")
    args = parser.parse_args()
    try:
        prepare_docs(args.commit, args.repository, args.sdk, args.notes, args.tag, args.check)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Release documentation preparation failed: {error}\n")
