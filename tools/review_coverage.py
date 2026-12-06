"""Summarize unique LCOV source lines per library crate, including inline tests."""

from collections import defaultdict
from pathlib import Path
import re
import sys


def review(records, crates):
    files = defaultdict(dict)
    path = None
    for raw in records:
        line = raw.rstrip("\r\n")
        if line.startswith("SF:"):
            if path is not None:
                raise ValueError("Unterminated source record")
            path = line[3:].replace("\\", "/")
            match = re.search(r"(?:^|/)crates/([^/]+)/src/(.+\.rs)$", path)
            key = match.groups() if match and match[1] in crates else None
        elif line.startswith("DA:"):
            if path is None:
                raise ValueError("Line outside source record")
            number, hits, *_ = line[3:].split(",")
            number, hits = int(number), int(hits)
            if number <= 0 or hits < 0:
                raise ValueError(f"Invalid line data in {path}")
            if key:
                rows = files[key]
                rows[number] = rows.get(number, False) or hits > 0
        elif line == "end_of_record":
            if path is None:
                raise ValueError("Unexpected end of record")
            path = None
    if path is not None:
        raise ValueError("Incomplete coverage report")
    counts = defaultdict(lambda: [0, 0])
    missed = []
    for (crate, source), rows in files.items():
        covered = sum(rows.values())
        counts[crate][0] += covered
        counts[crate][1] += len(rows)
        if covered < len(rows):
            missed.append((len(rows) - covered, f"{crate}/src/{source}"))
    empty = sorted(c for c in crates if not counts[c][0])
    if not crates or empty:
        raise ValueError(f"Missing or unexecuted crates: {empty}")
    return counts, sorted(missed, reverse=True)


def main():
    root = Path(__file__).resolve().parents[1]
    crates = {p.parent.name for p in (root / "crates").glob("*/Cargo.toml")}
    with open(sys.argv[1], encoding="utf-8") as stream:
        counts, missed = review(stream, crates)
    print("### Linux source coverage\n")
    print("Unique DA lines in crates/*/src, including test code in those directories.")
    print("Files without instrumentation are outside the denominator.\n")
    print("| Crate | Hit | Instrumented | Share |\n|---|---:|---:|---:|")
    total = tuple(map(sum, zip(*counts.values())))
    for name, (hit, lines) in [*sorted(counts.items()), ("Total", total)]:
        print(f"| {name} | {hit} | {lines} | {100 * hit / lines:.2f}% |")
    print("\nLargest uncovered line counts\n")
    for count, path in missed[:10]:
        print(f"- {path} — {count}")


if __name__ == "__main__":
    main()
