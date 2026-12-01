"""Build the browser version of sbomtool.

    python web/build.py                # write docs/index.html (runtime from a CDN)
    python web/build.py --check        # exit 1 if docs/index.html is out of date
    python web/build.py --site DIR     # write DIR/index.html for self-hosting

The page is a single file: the Python package source, the two pure-Python
wheels it depends on (web/vendor/) and the example SBOM are embedded in it.
The only thing loaded at run time is the Pyodide runtime (Python compiled to
WebAssembly), pinned in web/pyodide-runtime.json:

* default build: from cdn.jsdelivr.net, so the one file works anywhere,
  including when opened from disk;
* --site build: from a "pyodide/" folder next to index.html, so a website can
  serve everything itself. The site must place the files listed in
  web/pyodide-runtime.json in that folder (securemed.services does this with
  its tools/sync-tools.py).
"""

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = json.loads((ROOT / "web" / "pyodide-runtime.json").read_text())
CDN = "https://cdn.jsdelivr.net"
CDN_BASE = f"{CDN}/npm/pyodide@{RUNTIME['version']}/"
LOOKUP_HOSTS = [
    "https://www.cisa.gov", "https://raw.githubusercontent.com", "https://api.osv.dev",
    "https://services.nvd.nist.gov", "https://api.first.org", "https://endoflife.date",
]


def csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def build(self_hosted: bool = False) -> str:
    html = (ROOT / "web" / "template.html").read_text(encoding="utf-8")
    package = ROOT / "src" / "sbomtool"
    version = re.search(r'__version__ = "([^"]+)"', (package / "__init__.py").read_text()).group(1)
    runtime_from = "'self'" if self_hosted else CDN
    payload = {
        "base": "pyodide/" if self_hosted else CDN_BASE,
        "sources": {p.name: p.read_text(encoding="utf-8") for p in sorted(package.glob("*.py"))
                    if p.name != "__main__.py"},
        "wheels": [base64.b64encode(p.read_bytes()).decode()
                   for p in sorted((ROOT / "web" / "vendor").glob("*.whl"))],
        "example": (ROOT / "examples" / "infusion-pump.cdx.json").read_text(encoding="utf-8"),
    }
    # "<" is escaped so nothing in the embedded data can close the script element.
    data = json.dumps(payload, separators=(",", ":")).replace("<", "\\u003c")
    note = ("Runs the Python package in your browser with Pyodide"
            + ("." if self_hosted else ", loaded from cdn.jsdelivr.net."))
    html = html.replace("__VERSION__", version).replace("__RUNTIME_NOTE__", note)

    style = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
    script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
    csp = "; ".join([
        "default-src 'none'",
        f"script-src {csp_hash(script)} {runtime_from} blob: 'wasm-unsafe-eval'",
        "worker-src blob:",
        f"style-src {csp_hash(style)}",
        f"connect-src {runtime_from} " + " ".join(LOOKUP_HOSTS),
        "base-uri 'none'",
        "form-action 'none'",
    ])
    return html.replace("__CSP__", csp).replace("__PAYLOAD__", data)


def main() -> int:
    args = sys.argv[1:]
    if "--site" in args:
        out = Path(args[args.index("--site") + 1]) / "index.html"
        out.parent.mkdir(parents=True, exist_ok=True)
        html = build(self_hosted=True)
    else:
        out = ROOT / "docs" / "index.html"
        html = build()
        if "--check" in args:
            if not out.exists() or out.read_text(encoding="utf-8") != html:
                print("docs/index.html is out of date. Run: python web/build.py")
                return 1
            return 0
    out.write_text(html, encoding="utf-8")
    print(f"Wrote {out} ({len(html) // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
