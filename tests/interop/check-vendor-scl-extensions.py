"""Verify vendor extensions through both SCL tools for the accepted pinned ABB exports."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

SCL = "{http://www.iec.ch/61850/2003/SCL}"
# The strict importer exercises these three original refusals in engineering_exchange.rs.
REFUSED = {"BLG065J1M101Q04A1.cid", "BLG065J1M102Q04A1.cid", "MNSREF615_1.cid"}


def content(element):
    """Compare expanded names, attributes, text, child order and mixed-content tails."""
    def text(value):
        # Browser pretty-printing adds newline indentation between elements.
        return "" if not value or (not value.strip() and "\n" in value) else value
    return (element.tag, sorted(element.attrib.items()), text(element.text),
            [(content(child), text(child.tail)) for child in element])


def compare_device(original, exported, opaque=False):
    opaque = opaque or original.tag == SCL + "Private" or not original.tag.startswith(SCL)
    trimmed = 0
    assert original.tag == exported.tag and original.attrib == exported.attrib, original.tag
    assert len(original) == len(exported), original.tag
    for field in ("text", "tail"):
        before = getattr(original, field) or ""
        after = getattr(exported, field) or ""
        if before == after or (not before.strip() and not after.strip() and ("\n" in before or "\n" in after)):
            continue
        assert not opaque and field == "text" and original.tag == SCL + "Val" and before.strip() == after, (original.tag, field, repr(before)[:80], repr(after)[:80])
        trimmed += 1
    for a, b in zip(original, exported):
        trimmed += compare_device(a, b, opaque)
    return trimmed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("abb", "exports", "scl-tool"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--browser", type=Path, help="generate the exports before checking them")
    parser.add_argument("--modules", type=Path, help="directory containing the three pinned JS modules")
    args = parser.parse_args()
    if args.browser and not args.modules:
        parser.error("--browser needs --modules")
    files = sorted(args.abb.glob("*.cid"), key=lambda p: p.name)
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.name.encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    assert digest.hexdigest() == "eae25bcc80da29bc8c7ee13c5aff6844ae04c05ac7aa1c63c6ba20212c9d1233"
    args.exports.mkdir(exist_ok=True)
    count = private = foreign = 0
    trimmed = 0
    for path in files:
        if path.name in REFUSED:
            continue
        root = ET.parse(path).getroot()
        devices = [ied for ied in root.findall(SCL + "IED") if ied.find(".//" + SCL + "Server") is not None]
        assert len(devices) == 1, path
        device, = devices
        owner = device.attrib["name"]
        edition = "2.1" if root.get("release") == "4" else ("2.0" if root.get("version") else "1")
        saved = args.exports / (path.stem + "-open.cid")
        extracted = args.exports / (path.stem + "-meinberg.cid")
        if args.browser:
            subprocess.run([sys.executable, Path(__file__).with_name("openscd-station-roundtrip.py"),
                            "--browser", args.browser, "--modules", args.modules, "--input", path, "--output", saved], check=True)
            subprocess.run([sys.executable, Path(__file__).with_name("export-meinberg-test-iid.py"),
                            "--browser", args.browser, "--plugin", args.modules / "mbg-ied-extractor.js",
                            "--reopen", saved, "--device", owner, "--extension", ".cid", "--output", extracted], check=True)
        for candidate in (saved, extracted):
            subprocess.run([args.scl_tool, "validate", "--edition", edition, "--input", candidate], check=True,
                           stdout=subprocess.DEVNULL)
        assert content(root) == content(ET.parse(saved).getroot()), saved
        selected = ET.parse(extracted).getroot().findall(SCL + "IED")
        assert len(selected) == 1, extracted
        trimmed += compare_device(device, selected[0])
        private += sum(n.tag == SCL + "Private" for n in device.iter())
        foreign += sum(not n.tag.startswith(SCL) for n in device.iter())
        count += 1
    assert (count, private, foreign, trimmed) == (18, 8471, 56562, 425)
    print(f"PASS {count} vendor CIDs via two tools, {private} Private elements, {foreign} foreign elements, {trimmed} trimmed Val strings")


if __name__ == "__main__":
    main()
