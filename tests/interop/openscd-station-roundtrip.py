"""Open and save a local station through the two published OpenSCD menu plugins."""
import argparse
import base64
import hashlib
import json
from pathlib import Path

from scl_browser_export import export

MODULES = {
    "oscd-open": "491b8d4e0ac09f6b8b6ec23b673fbb57b8fc6b12e94d5dd9064ff2d1c8d72476",
    "oscd-save": "43db279276529a7c2549c899ab237ff994e789714b2f9557769273bf0fe6dc99",
}

PAGE = """<!doctype html><meta charset="utf-8"><pre id="result"></pre><script type="module">
try {
  const open = (await import("data:text/javascript;base64,OPEN_MODULE")).default;
  const save = (await import("data:text/javascript;base64,SAVE_MODULE")).default;
  customElements.define("station-open", open);
  customElements.define("station-save", save);
  const reader = document.createElement("station-open");
  document.body.append(reader);
  await reader.updateComplete;
  const opened = new Promise(resolve => reader.addEventListener("oscd-open", resolve, {once:true}));
  const transfer = new DataTransfer();
  transfer.items.add(new File([Uint8Array.from(atob("STATION_BYTES"), c => c.charCodeAt(0))], INPUT_NAME));
  reader.input.files = transfer.files;
  reader.input.dispatchEvent(new Event("change"));
  const {doc, docName} = (await opened).detail;
  if (doc.querySelector("parsererror")) throw Error("malformed station XML");
  if (!doc.querySelector("SCL > IED"))
    throw Error("missing station or device");
  const writer = document.createElement("station-save");
  writer.doc = doc;
  writer.docName = docName;
  let download;
  HTMLAnchorElement.prototype.click = function(){ download = {name:this.download, url:this.href}; };
  await writer.run();
  if (download?.name !== INPUT_NAME) throw Error("missing station download");
  const bytes = new Uint8Array(await (await fetch(download.url)).arrayBuffer());
  const chunks = [];
  for (let i = 0; i < bytes.length; i += 32768)
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + 32768)));
  result.textContent = btoa(chunks.join(""));
} catch (error) { result.textContent = "ERROR: " + error.message; }
</script>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("browser", "modules", "input", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    page = PAGE.replace("INPUT_NAME", json.dumps(args.input.name).replace("<", r"\u003c"))
    for name, expected in MODULES.items():
        payload = (args.modules / (name + ".js")).read_bytes()
        if hashlib.sha256(payload).hexdigest() != expected:
            raise ValueError("unexpected revision of " + name)
        page = page.replace(name.split("-")[1].upper() + "_MODULE", base64.b64encode(payload).decode())
    page = page.replace("STATION_BYTES", base64.b64encode(args.input.read_bytes()).decode())
    args.output.write_bytes(export(args.browser, page))


if __name__ == "__main__":
    main()
