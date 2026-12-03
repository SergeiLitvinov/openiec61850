"""Capture a test plugin download in a fresh local browser profile."""
import base64
import html
import re
import subprocess
import tempfile
from pathlib import Path


def export(browser, markup):
    with tempfile.TemporaryDirectory() as temp:
        page = Path(temp) / "exchange.html"
        page.write_text(markup, encoding="utf-8")
        dom = subprocess.check_output([browser, "--headless", "--disable-gpu", "--no-first-run",
                                       "--disable-background-networking", "--user-data-dir=" + str(page.parent / "profile"),
                                       "--virtual-time-budget=5000", "--dump-dom", page.as_uri()], timeout=45)
        match = re.search(rb'<pre id="result">([^<]*)</pre>', dom)
        if not match or not match[1] or match[1].startswith(b"ERROR"):
            raise RuntimeError(html.unescape(match[1].decode()) if match else "missing export")
        return base64.b64decode(match[1], validate=True)
