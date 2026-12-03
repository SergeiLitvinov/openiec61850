"""Export the project's edited station with the separately installed Meinberg IID plugin."""
import argparse
import base64
import hashlib
import json
from scl_browser_export import export
from pathlib import Path

PLUGIN_SHA = "f8c1aaade70b170172e69f392fb33401430b6473d28fd3b891ab6412670a29c8"
PAGE = """<!doctype html><meta charset="utf-8"><pre id="result"></pre><script type="module">
try {
  const {default: Extractor} = await import("data:text/javascript;base64,MODULE");
  customElements.define("test-ied-extractor", Extractor);
  const plugin = document.createElement("test-ied-extractor");
  const station = new DOMParser().parseFromString(new TextDecoder().decode(Uint8Array.from(atob("STATION"), c => c.charCodeAt(0))), "application/xml");
  if (station.querySelector("parsererror")) throw Error("malformed station XML");
  // The test operator owns these two device settings in the authored exchange fixture.
  if (APPLY_EDITS) {
    station.querySelector('IED[name="TestIED"] ClientServices').setAttribute("sv", "true");
    station.querySelector('LN0 > DOI[name="Mod"] > DAI[name="stVal"] > Val').textContent = "true";
  }
  plugin.doc = station;
  document.body.append(plugin);
  await plugin.updateComplete;
  const selection = document.createElement("input");
  selection.setAttribute("value", DEVICE_NAME);
  plugin._handleIedSelection({target: selection});
  plugin.extensionType = EXPORT_EXTENSION;
  let file;
  HTMLAnchorElement.prototype.click = function() { file = {name: this.download, url: this.href}; };
  plugin._handleDownload();
  if (file?.name !== DEVICE_NAME + EXPORT_EXTENSION) throw Error(JSON.stringify(plugin.extensionStatuses[EXPORT_EXTENSION]));
  const bytes = new Uint8Array(await (await fetch(file.url)).arrayBuffer());
  const chunks = [];
  for (let i = 0; i < bytes.length; i += 32768)
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + 32768)));
  result.textContent = btoa(chunks.join(""));
} catch (e) { result.textContent = "ERROR: " + e.message; }
</script>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("browser", "plugin", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--input-station", type=Path, help="start device edits on this station export")
    mode.add_argument("--reopen", type=Path, help="reopen this merged station without editing")
    parser.add_argument("--device", default="TestIED")
    parser.add_argument("--extension", choices=[".cid", ".iid"], default=".iid")
    args = parser.parse_args()
    plugin = args.plugin.read_bytes()
    if hashlib.sha256(plugin).hexdigest() != PLUGIN_SHA:
        raise ValueError("unexpected Meinberg plugin revision")
    station = Path(__file__).resolve().parents[2] / "crates/openiec61850-scl/tests/fixtures/exchange/station.scd"
    station = args.reopen or args.input_station or station
    markup = PAGE.replace("APPLY_EDITS", "false" if args.reopen else "true").replace("MODULE", base64.b64encode(plugin).decode())
    markup = markup.replace("DEVICE_NAME", json.dumps(args.device).replace("<", r"\u003c")).replace("EXPORT_EXTENSION", json.dumps(args.extension))
    payload = export(args.browser, markup.replace("STATION", base64.b64encode(station.read_bytes()).decode()))
    args.output.write_bytes(payload)
    print(f"{args.device}{args.extension} {len(payload)} bytes SHA-256 {hashlib.sha256(payload).hexdigest()}")


if __name__ == "__main__":
    main()
