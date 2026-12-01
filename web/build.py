"""Build docs/index.html, the browser version of sbomtool.

    python web/build.py           # write docs/index.html
    python web/build.py --check   # exit 1 if docs/index.html is out of date

The page is a single self-contained file: the Python package source, the two
pure-Python wheels it depends on (web/vendor/) and the example SBOM are
embedded in it. Only the Pyodide runtime is loaded from a CDN at run time.
"""

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYODIDE_VERSION = "314.0.8"
PYODIDE_BASE = f"https://cdn.jsdelivr.net/npm/pyodide@{PYODIDE_VERSION}/"
LOOKUP_HOSTS = [
    "https://www.cisa.gov", "https://raw.githubusercontent.com", "https://api.osv.dev",
    "https://services.nvd.nist.gov", "https://api.first.org", "https://endoflife.date",
]


def csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def build() -> str:
    html = (ROOT / "web" / "template.html").read_text(encoding="utf-8")
    package = ROOT / "src" / "sbomtool"
    version = re.search(r'__version__ = "([^"]+)"', (package / "__init__.py").read_text()).group(1)
    payload = {
        "base": PYODIDE_BASE,
        "sources": {p.name: p.read_text(encoding="utf-8") for p in sorted(package.glob("*.py"))
                    if p.name != "__main__.py"},
        "wheels": [base64.b64encode(p.read_bytes()).decode()
                   for p in sorted((ROOT / "web" / "vendor").glob("*.whl"))],
        "example": (ROOT / "examples" / "infusion-pump.cdx.json").read_text(encoding="utf-8"),
    }
    # "<" is escaped so nothing in the embedded data can close the script element.
    data = json.dumps(payload, separators=(",", ":")).replace("<", "\\u003c")

    style = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
    script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
    csp = "; ".join([
        "default-src 'none'",
        f"script-src {csp_hash(script)} https://cdn.jsdelivr.net blob: 'wasm-unsafe-eval'",
        "worker-src blob:",
        f"style-src {csp_hash(style)}",
        "connect-src https://cdn.jsdelivr.net " + " ".join(LOOKUP_HOSTS),
        "base-uri 'none'",
        "form-action 'none'",
    ])
    return (html.replace("__CSP__", csp).replace("__VERSION__", version)
            .replace("__PAYLOAD__", data))


def main() -> int:
    out = ROOT / "docs" / "index.html"
    html = build()
    if "--check" in sys.argv:
        if not out.exists() or out.read_text(encoding="utf-8") != html:
            print("docs/index.html is out of date. Run: python web/build.py")
            return 1
        return 0
    out.write_text(html, encoding="utf-8")
    print(f"Wrote {out} ({len(html) // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
