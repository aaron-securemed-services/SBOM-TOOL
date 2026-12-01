"""Bridge between the browser page (docs/index.html) and the rest of sbomtool.

The page runs this same Python package inside the browser with Pyodide, so the
web version and the command line produce identical files. Every function here
takes and returns plain strings or bytes so it is easy to call from JavaScript,
and can be exercised by ordinary tests.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
from datetime import date
from typing import Any, Callable, Dict, Optional

from . import sca
from .cli import load, template_sbom
from .cyclonedx import to_cyclonedx
from .excel import write_workbook
from .model import Sbom, now_iso
from .spdx import to_spdx
from .validate import gap_check

_state: Dict[str, Any] = {"sbom": None, "stem": "sbom"}


def _bytes(data) -> bytes:
    if hasattr(data, "to_py"):      # a JavaScript Uint8Array handed over by Pyodide
        data = data.to_py()
    return bytes(data)


def _view() -> str:
    sbom: Sbom = _state["sbom"]
    summary = sca.summarize(sbom)
    return json.dumps({
        "stem": _state["stem"],
        "info": {
            "device_name": sbom.device_name, "device_version": sbom.device_version,
            "manufacturer": sbom.manufacturer, "author": sbom.author,
            "timestamp": sbom.timestamp, "format": sbom.source_format or "Excel workbook",
        },
        "summary": {k: summary[k] for k in
                    ("as_of", "components", "vulnerabilities", "kev", "untriaged", "eos_counts")},
        "components": summary["rows"],
        "vulnerabilities": [{
            "ref": v.component_ref,
            "component": (lambda c: f"{c.name} {c.version}".strip() if c else v.component_ref)(
                sbom.component(v.component_ref)),
            "id": v.id, "severity": v.severity, "score": v.cvss_score, "kev": v.kev,
            "epss": v.epss, "status": v.status, "source": v.source,
            "assessed": bool(v.risk_assessment.strip()),
        } for v in sbom.vulnerabilities],
        "findings": [vars(f) for f in gap_check(sbom)],
    })


def _error(exc: Exception) -> str:
    return json.dumps({"error": str(exc)})


def load_file(name: str, data) -> str:
    """Load an uploaded .xlsx / CycloneDX JSON / SPDX JSON file. Returns a JSON view."""
    name = re.split(r"[\\/]", str(name))[-1] or "sbom.json"
    suffix = ".xlsx" if name.lower().endswith((".xlsx", ".xlsm")) else ".json"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "upload" + suffix)
        with open(path, "wb") as fh:
            fh.write(_bytes(data))
        try:
            sbom = load(path)
        except Exception as exc:    # report every problem with the file to the page
            message = str(exc).replace(path, name)
            if not isinstance(exc, ValueError):
                message = f"{name}: could not be read as an SBOM workbook or JSON file ({message})"
            return json.dumps({"error": message})
    _state["sbom"] = sbom
    _state["stem"] = re.sub(r"[^A-Za-z0-9._-]+", "-", name.split(".")[0]) or "sbom"
    return _view()


def export(kind: str) -> bytes:
    """Return the current SBOM as 'xlsx', 'sca' (xlsx with summary), 'cyclonedx' or 'spdx'."""
    sbom: Sbom = _state["sbom"]
    if sbom is None:
        raise ValueError("No SBOM loaded")
    if kind in ("cyclonedx", "spdx"):
        if not sbom.timestamp:
            sbom.timestamp = now_iso()
        doc = to_spdx(sbom) if kind == "spdx" else to_cyclonedx(sbom)
        return (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "out.xlsx")
        if kind == "sca":
            write_workbook(sbom, path, summary=sca.summarize(sbom), findings=gap_check(sbom))
        else:
            write_workbook(sbom, path)
        with open(path, "rb") as fh:
            return fh.read()


def template(example: bool = False) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "template.xlsx")
        write_workbook(template_sbom(bool(example)), path)
        with open(path, "rb") as fh:
            return fh.read()


def browser_fetch(url: str, data: Optional[dict] = None, headers: Optional[dict] = None,
                  timeout: int = 30) -> Any:
    """Same contract as sca.fetch_json, using the browser's own networking.

    Runs inside a web worker, where a blocking request is acceptable.
    """
    from js import XMLHttpRequest  # only exists inside Pyodide

    host = urllib.parse.urlparse(url).netloc
    xhr = XMLHttpRequest.new()
    xhr.open("POST" if data is not None else "GET", url, False)
    if data is not None:
        xhr.setRequestHeader("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        xhr.setRequestHeader(key, value)
    try:
        xhr.send(json.dumps(data) if data is not None else None)
    except Exception:
        raise OSError(f"{host}: offline, blocked, or the site does not allow requests "
                      "from web pages") from None
    if xhr.status >= 400 or xhr.status == 0:
        raise urllib.error.HTTPError(url, xhr.status, xhr.statusText or "error", None, None)
    return json.loads(xhr.responseText)


def run_sca(options_json: str, fetch: Optional[Callable] = None,
            log: Optional[Callable] = None) -> str:
    """Add CVEs and run the selected look-ups on the loaded SBOM. Returns a JSON view."""
    sbom: Sbom = _state["sbom"]
    if sbom is None:
        return _error(ValueError("Open an SBOM first"))
    opts = json.loads(options_json or "{}")
    fetch = fetch or browser_fetch
    log = log or print

    try:
        if opts.get("add_cves"):
            log(f"Added {sca.add_manual_cves(sbom, opts['add_cves'])} CVE(s) by hand")
    except ValueError as exc:
        return _error(ValueError(str(exc).split(": ", 1)[-1]))

    def step(title, action):
        log(title)
        try:
            log("  " + action())
        except Exception as exc:
            log(f"  failed: {exc}")

    if opts.get("eol"):
        step("Looking up end-of-support dates on endoflife.date ...",
             lambda: f"filled {sca.enrich_eos(sbom, fetch, log)} blank end-of-support date(s)")
    if opts.get("osv"):
        step("Looking up vulnerabilities on OSV.dev (by purl) ...",
             lambda: f"added {sca.enrich_osv(sbom, fetch, log)} finding(s)")
    if opts.get("nvd"):
        step("Looking up vulnerabilities on the NVD (by CPE; about 7 seconds per component) ...",
             lambda: f"added {sca.enrich_nvd(sbom, fetch, log)} finding(s)")
    if opts.get("kev") or opts.get("kev_data"):
        def kev_step():
            if opts.get("kev_data"):
                with tempfile.TemporaryDirectory() as tmp:
                    path = os.path.join(tmp, "kev.json")
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(opts["kev_data"])
                    kev = sca.load_kev(path)
            else:
                kev = sca.load_kev(None, fetch, log)
            return (f"{sca.apply_kev(sbom, kev)} of {len(sbom.vulnerabilities)} listed "
                    f"vulnerabilities are in KEV ({len(kev)} entries in catalog)")
        step("Checking CVEs against the CISA Known Exploited Vulnerabilities catalog ...", kev_step)
    if opts.get("epss"):
        step("Fetching EPSS scores ...", lambda: f"scored {sca.enrich_epss(sbom, fetch, log)} CVE(s)")
    if any(opts.get(k) for k in ("eol", "osv", "nvd", "kev", "kev_data", "epss")):
        log(f"Done ({date.today().isoformat()}).")
    return _view()
