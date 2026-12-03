"""Check the required disclosure sections in notes for a tagged candidate."""

from datetime import date
from pathlib import Path
import re
import sys


REQUIRED = ("Compatibility and standards", "Verification", "Security", "Limitations", "Support")


def check_notes(path, tag):
    notes = path.read_text(encoding="utf-8")
    if notes.splitlines()[:1] != [f"# {tag}"]:
        raise ValueError(f"Expected first heading '# {tag}'")
    headings = list(re.finditer(r"^## ([^\n]+)$", notes, re.MULTILINE))
    sections = {}
    for index, heading in enumerate(headings):
        name = heading[1].strip()
        if name in sections:
            raise ValueError(f"Duplicate section: {name}")
        end = headings[index + 1].start() if index + 1 < len(headings) else len(notes)
        sections[name] = notes[heading.end():end].strip()
    for name in REQUIRED:
        body = sections.get(name, "")
        if not body or re.search(r"(?im)^\s*(?:[-*]\s+)?(?:TODO|TBD)\b", body):
            raise ValueError(f"Missing or unfinished section: {name}")
    for link in ("../SECURITY.md", "../docs/DEVELOPMENT.md"):
        if f"]({link})" not in notes:
            raise ValueError(f"Missing link to {link}")
    version = tag.partition("+")[0]
    if not version.startswith("v0.") and "-" not in version:
        match = re.search(r"^Security support through: (\d{4}-\d{2}-\d{2})$", sections["Support"], re.MULTILINE)
        if match is None:
            raise ValueError("Stable releases require an ISO security support deadline")
        date.fromisoformat(match[1])


if __name__ == "__main__":
    tag, file = sys.argv[1:]
    try:
        check_notes(Path(file), tag)
    except (OSError, ValueError) as error:
        sys.exit(f"Release notes check failed: {error}")
