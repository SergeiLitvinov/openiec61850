"""Compare the pinned OpenSCD reader and Meinberg CID exporter on identical input bytes."""
import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from scl_browser_export import export

OPEN = "491b8d4e0ac09f6b8b6ec23b673fbb57b8fc6b12e94d5dd9064ff2d1c8d72476"
MEINBERG = "f8c1aaade70b170172e69f392fb33401430b6473d28fd3b891ab6412670a29c8"

PAGE = """<!doctype html><meta charset="utf-8"><pre id="result"></pre><script type="module">
try {
  customElements.define("station-reader", (await import("data:text/javascript;base64,OPEN_JS")).default);
  customElements.define("device-writer", (await import("data:text/javascript;base64,MBG_JS")).default);
  const bytes = Uint8Array.from(atob("FILE_BYTES"), c => c.charCodeAt(0));
  const device = DEVICE_NAME;
  const reader = document.body.appendChild(document.createElement("station-reader"));
  await reader.updateComplete;
  const opened = new Promise(resolve => reader.addEventListener("oscd-open", resolve, {once:true}));
  const transfer = new DataTransfer();
  transfer.items.add(new File([bytes], "station.cid"));
  reader.input.files = transfer.files;
  reader.input.dispatchEvent(new Event("change"));
  const {doc} = (await opened).detail;
  const parseError = !!doc.querySelector("parsererror");
  const writer = document.createElement("device-writer");
  writer.doc = doc;
  document.body.append(writer);
  await writer.updateComplete;
  const selection = document.createElement("input");
  selection.setAttribute("value", device);
  writer._handleIedSelection({target:selection});
  writer.extensionType = ".cid";
  let download;
  HTMLAnchorElement.prototype.click = function(){ download = this; };
  writer._handleDownload();
  let exported = false;
  if (download) {
    const cid = new DOMParser().parseFromString(await (await fetch(download.href)).text(), "application/xml");
    exported = !cid.querySelector("parsererror") && cid.documentElement.localName === "SCL"
            && Array.from(cid.querySelectorAll("SCL > IED")).some(e => e.getAttribute("name") === device);
    if (!exported || download.download !== device + ".cid") throw Error("invalid CID download");
  }
  result.textContent = btoa(JSON.stringify([parseError,exported]));
} catch (error) {result.textContent = "ERROR: " + error.message;}
</script>"""


def module(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected plugin revision: {path}")
    return base64.b64encode(data).decode()


def check_guarded_exports(args, sample, device):
    scripts = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as scratch:
        station = Path(scratch) / "truncated.cid"
        station.write_bytes(sample)
        output = Path(scratch) / "existing.cid"
        previous = b"existing output"
        output.write_bytes(previous)
        for script, options in [
            ("openscd-station-roundtrip.py", ["--modules", args.modules, "--input", station]),
            ("export-meinberg-test-iid.py", ["--plugin", args.modules / "mbg-ied-extractor.js",
                                             "--reopen", station, "--device", device, "--extension", ".cid"]),
        ]:
            result = subprocess.run([sys.executable, scripts / script, "--browser", args.browser,
                                     "--output", output, *options], capture_output=True, timeout=60)
            if (result.returncode == 0 or b"RuntimeError: ERROR: malformed station XML" not in result.stderr
                    or output.read_bytes() != previous):
                raise RuntimeError(f"{script} failed to preserve output on malformed input: {result.stderr[-500:]!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("browser", "modules", "abb", "fuhua"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    page = PAGE.replace("OPEN_JS", module(args.modules / "oscd-open.js", OPEN))
    page = page.replace("MBG_JS", module(args.modules / "mbg-ied-extractor.js", MEINBERG))
    for path, device in [(args.abb, "ZX0REF630A1"), (args.fuhua, "IED1")]:
        data = path.read_bytes()
        cases = {"exact": data, "extra": data + b" ", "early": data[:4],
                 "late": data[:data.rindex(b"</SCL>") + 4]}
        rows = []
        for name, sample in cases.items():
            markup = page.replace("DEVICE_NAME", json.dumps(device)).replace("FILE_BYTES", base64.b64encode(sample).decode())
            outcome = json.loads(export(args.browser, markup))
            rows.append([name, *outcome])
        print(device, rows, flush=True)
        expected = [["exact", False, True], ["extra", False, True], ["early", True, False], ["late", True, True]]
        if rows != expected:
            raise ValueError(f"{device}: unexpected plugin outcomes {rows}")
        check_guarded_exports(args, cases["late"], device)


if __name__ == "__main__":
    main()
