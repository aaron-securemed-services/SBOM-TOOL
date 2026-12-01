"""Software composition analysis helpers: end-of-support status, CISA KEV,
and optional look-ups against public vulnerability / lifecycle databases.

Everything that touches the network goes through ``fetch_json`` so that it can
be replaced in tests and so students can read exactly what is sent where.
Only component identifiers (purl / CPE / CVE IDs / product names) are sent -
never the device name or manufacturer.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import __version__
from .model import Component, Sbom, Vulnerability, iso_date, parse_date, severity_from_score

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # CISA's own GitHub mirror of the same catalog.
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
OSV_API = "https://api.osv.dev/v1"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
EOL_API = "https://endoflife.date/api"

EOS_PAST = "Past end of support"
EOS_UNSUPPORTED = "Unsupported (no date given)"
EOS_SOON = "End of support within 12 months"
EOS_OK = "Supported"
EOS_UNKNOWN = "Unknown"
EOS_BAD_DATE = "Check date format"

Fetcher = Callable[..., Any]


def fetch_json(url: str, data: Optional[dict] = None, headers: Optional[dict] = None,
               timeout: int = 30) -> Any:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={
        "User-Agent": f"sbomtool/{__version__} (educational)",
        "Accept": "application/json",
        **({"Content-Type": "application/json"} if body else {}),
        **(headers or {}),
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# --------------------------------------------------------------------------
# End of support
# --------------------------------------------------------------------------

def eos_status(comp: Component, today: Optional[date] = None,
               warn_days: int = 365) -> Tuple[str, Optional[int]]:
    """Classify a component's support position. Returns (status, days until EOS)."""
    today = today or date.today()
    if comp.eos_date:
        eos = parse_date(comp.eos_date)
        if eos is None:
            return EOS_BAD_DATE, None
        days = (eos - today).days
        if days < 0:
            return EOS_PAST, days
        if days <= warn_days:
            return EOS_SOON, days
        return EOS_OK, days
    if comp.support_level in ("No longer maintained", "Abandoned"):
        return EOS_UNSUPPORTED, None
    return EOS_UNKNOWN, None


# Component name -> endoflife.date product slug, for names that differ.
EOL_ALIASES = {
    "linux": "linux", "linux-kernel": "linux", "linux_kernel": "linux", "kernel": "linux",
    "node": "nodejs", "node.js": "nodejs", "nodejs": "nodejs",
    "python": "python", "cpython": "python", "openssl": "openssl",
    "postgres": "postgresql", "postgresql": "postgresql", "mysql": "mysql",
    "mariadb": "mariadb", "sqlite": "sqlite", "nginx": "nginx",
    "httpd": "apache-http-server", "apache": "apache-http-server",
    "apache-http-server": "apache-http-server", "tomcat": "tomcat",
    "ubuntu": "ubuntu", "debian": "debian", "alpine": "alpine-linux",
    "alpine-linux": "alpine-linux", "windows": "windows",
    "windows-embedded": "windows-embedded", "dotnet": "dotnet", ".net": "dotnet",
    "java": "oracle-jdk", "openjdk": "oracle-jdk", "qt": "qt", "redis": "redis",
    "mongodb": "mongodb", "spring-boot": "spring-boot",
    "spring-framework": "spring-framework", "log4j": "log4j", "log4j-core": "log4j",
    "angular": "angular", "react": "react", "django": "django", "busybox": "busybox",
    "freertos": "freertos", "yocto": "yocto", "zephyr": "zephyr", "android": "android",
    "curl": "curl", "php": "php", "ruby": "ruby", "go": "go", "golang": "go",
}


def _eol_slug(name: str) -> str:
    key = name.strip().lower()
    return EOL_ALIASES.get(key, re.sub(r"[^a-z0-9.+]+", "-", key).strip("-"))


def _match_cycle(version: str, cycles: List[dict]) -> Optional[dict]:
    best = None
    for cyc in cycles:
        name = str(cyc.get("cycle", ""))
        if not name:
            continue
        if version == name or version.startswith(name + ".") or version.startswith(name + "-") \
                or re.match(re.escape(name) + r"[a-z]", version):
            if best is None or len(name) > len(str(best.get("cycle"))):
                best = cyc
    return best


def enrich_eos(sbom: Sbom, fetch: Fetcher = fetch_json, log=print) -> int:
    """Fill blank EOS dates from endoflife.date. Never overwrites what you typed."""
    cache: Dict[str, Optional[list]] = {}
    filled = 0
    for comp in sbom.components:
        if comp.eos_date or not comp.name or not comp.version:
            continue
        slug = _eol_slug(comp.name)
        if slug not in cache:
            try:
                cache[slug] = fetch(f"{EOL_API}/{urllib.parse.quote(slug)}.json")
            except urllib.error.HTTPError as exc:
                cache[slug] = None
                if exc.code != 404:
                    log(f"  endoflife.date: {slug}: HTTP {exc.code}")
            except Exception as exc:  # network trouble: report and carry on
                cache[slug] = None
                log(f"  endoflife.date: {slug}: {exc}")
        cycles = cache[slug]
        if not isinstance(cycles, list):
            continue
        cyc = _match_cycle(comp.version, cycles)
        if not cyc:
            continue
        eol = cyc.get("eol")
        if isinstance(eol, str) and parse_date(eol):
            comp.eos_date = iso_date(eol)
            comp.eos_source = (f"endoflife.date ({slug} {cyc.get('cycle')}) - "
                               "community data, confirm with the supplier")
            if not comp.support_level:
                comp.support_level = ("No longer maintained"
                                      if parse_date(eol) < date.today() else "Actively maintained")
            filled += 1
        elif eol is False and not comp.eos_source:
            comp.eos_source = (f"endoflife.date ({slug} {cyc.get('cycle')}): "
                               "no end-of-life date announced yet")
    return filled


# --------------------------------------------------------------------------
# CVSS
# --------------------------------------------------------------------------

def cvss3_base_score(vector: str) -> Optional[float]:
    """Compute the CVSS v3.0/v3.1 base score from a vector string."""
    try:
        m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
        if not m.get("CVSS", "").startswith("3"):
            return None
        scope_changed = m["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
              "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    except (KeyError, ValueError):
        return None
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min((1.08 if scope_changed else 1.0) * (impact + exploitability), 10)
    return math.ceil(round(raw * 100000) / 10000) / 10  # CVSS "round up" to 1 decimal


# --------------------------------------------------------------------------
# Merging findings
# --------------------------------------------------------------------------

def _merge(sbom: Sbom, found: Vulnerability) -> bool:
    """Add a finding, or fill blanks on an existing row. True if a row was added."""
    for existing in sbom.vulnerabilities:
        if existing.component_ref == found.component_ref and existing.id.upper() == found.id.upper():
            for attr in ("source", "description", "cvss_vector", "severity", "cwe", "published"):
                if not getattr(existing, attr) and getattr(found, attr):
                    setattr(existing, attr, getattr(found, attr))
            if existing.cvss_score is None:
                existing.cvss_score = found.cvss_score
            return False
    if not found.status:
        found.status = "in_triage"
    sbom.vulnerabilities.append(found)
    return True


# --------------------------------------------------------------------------
# CISA Known Exploited Vulnerabilities
# --------------------------------------------------------------------------

def load_kev(path: Optional[str] = None, fetch: Fetcher = fetch_json, log=print) -> Dict[str, dict]:
    """Return the KEV catalog as {CVE-ID: entry}, from a file or from CISA."""
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    else:
        doc, last = None, None
        for url in KEV_URLS:
            try:
                doc = fetch(url)
                break
            except Exception as exc:
                last = exc
                log(f"  KEV: {urllib.parse.urlparse(url).netloc} not reachable, trying the next source ({exc})")
        if doc is None:
            raise RuntimeError(f"Could not download the CISA KEV catalog: {last}")
    return {e["cveID"].upper(): e for e in doc.get("vulnerabilities", []) if e.get("cveID")}


def apply_kev(sbom: Sbom, kev: Dict[str, dict]) -> int:
    """Flag every listed CVE that is in the KEV catalog. Returns how many matched."""
    hits = 0
    for v in sbom.vulnerabilities:
        entry = kev.get(v.id.upper())
        if not entry:
            v.kev = False
            continue
        hits += 1
        v.kev = True
        v.kev_date_added = entry.get("dateAdded", "")
        v.kev_due_date = entry.get("dueDate", "")
        v.kev_ransomware = entry.get("knownRansomwareCampaignUse", "")
        if not v.description:
            v.description = entry.get("shortDescription", "") or entry.get("vulnerabilityName", "")
        if not v.cwe and entry.get("cwes"):
            v.cwe = "; ".join(entry["cwes"])
    return hits


# --------------------------------------------------------------------------
# OSV.dev (look-up by package URL)
# --------------------------------------------------------------------------

def _from_osv(ref: str, osv: dict) -> Vulnerability:
    aliases = [osv.get("id", "")] + list(osv.get("aliases") or [])
    cve = next((a for a in aliases if a.upper().startswith("CVE-")), osv.get("id", ""))
    vector = ""
    for sev in osv.get("severity") or []:
        if sev.get("type") in ("CVSS_V3", "CVSS_V4") and (not vector or sev["type"] == "CVSS_V3"):
            vector = sev.get("score", "")
    score = cvss3_base_score(vector) if vector else None
    db = osv.get("database_specific") or {}
    label = str(db.get("severity", "")).lower()
    label = {"moderate": "medium"}.get(label, label)
    text = osv.get("summary") or (osv.get("details") or "")
    return Vulnerability(
        component_ref=ref, id=cve, source="OSV",
        description=text.strip()[:1000],
        cvss_score=score, cvss_vector=vector,
        severity=severity_from_score(score) or label,
        cwe="; ".join(db.get("cwe_ids") or []),
        published=iso_date(osv.get("published", "")),
    )


def enrich_osv(sbom: Sbom, fetch: Fetcher = fetch_json, log=print) -> int:
    targets = [c for c in sbom.components if c.purl]
    if not targets:
        log("  OSV: no components have a purl, nothing to look up")
        return 0
    added = 0
    details: Dict[str, dict] = {}
    for start in range(0, len(targets), 100):
        chunk = targets[start:start + 100]
        result = fetch(f"{OSV_API}/querybatch",
                       data={"queries": [{"package": {"purl": c.purl}} for c in chunk]})
        for comp, res in zip(chunk, result.get("results") or []):
            for stub in (res or {}).get("vulns") or []:
                vid = stub.get("id")
                if not vid:
                    continue
                if vid not in details:
                    try:
                        details[vid] = fetch(f"{OSV_API}/vulns/{urllib.parse.quote(vid)}")
                    except Exception as exc:
                        log(f"  OSV: {vid}: {exc}")
                        details[vid] = {"id": vid}
                if _merge(sbom, _from_osv(comp.ref, details[vid])):
                    added += 1
    return added


# --------------------------------------------------------------------------
# NVD (look-up by CPE, and detail look-up by CVE ID)
# --------------------------------------------------------------------------

def _from_nvd(ref: str, cve: dict) -> Vulnerability:
    desc = next((d.get("value", "") for d in cve.get("descriptions") or []
                 if d.get("lang") == "en"), "")
    score, vector = None, ""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if metrics.get(key):
            entries = metrics[key]
            pick = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = pick.get("cvssData") or {}
            score, vector = data.get("baseScore"), data.get("vectorString", "")
            break
    cwes = []
    for weakness in cve.get("weaknesses") or []:
        for d in weakness.get("description") or []:
            if d.get("value", "").startswith("CWE-") and d["value"] not in cwes:
                cwes.append(d["value"])
    return Vulnerability(
        component_ref=ref, id=cve.get("id", ""), source="NVD", description=desc[:1000],
        cvss_score=score, cvss_vector=vector, severity=severity_from_score(score),
        cwe="; ".join(cwes), published=iso_date(cve.get("published", "")),
    )


def enrich_nvd(sbom: Sbom, fetch: Fetcher = fetch_json, log=print,
               api_key: Optional[str] = None, sleep=time.sleep) -> int:
    """Look up CVEs by CPE, then fill in details for CVEs that have no score yet.

    NVD allows 5 requests per 30 seconds without an API key (50 with one), so
    this is slow on purpose. Set NVD_API_KEY to speed it up.
    """
    api_key = api_key or os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    pause = 0.7 if api_key else 6.5
    added, first = 0, True

    def call(query: dict):
        nonlocal first
        if not first:
            sleep(pause)
        first = False
        return fetch(f"{NVD_API}?{urllib.parse.urlencode(query)}", headers=headers)

    for comp in sbom.components:
        if not comp.cpe.startswith("cpe:2.3:"):
            continue
        try:
            result = call({"cpeName": comp.cpe})
        except Exception as exc:
            log(f"  NVD: {comp.name}: {exc}")
            continue
        for item in result.get("vulnerabilities") or []:
            if _merge(sbom, _from_nvd(comp.ref, item.get("cve") or {})):
                added += 1

    seen: Dict[str, Optional[dict]] = {}
    for v in sbom.vulnerabilities:
        if v.cvss_score is not None or not v.id.upper().startswith("CVE-"):
            continue
        key = v.id.upper()
        if key not in seen:
            try:
                items = call({"cveId": key}).get("vulnerabilities") or []
                seen[key] = items[0].get("cve") if items else None
            except Exception as exc:
                log(f"  NVD: {key}: {exc}")
                seen[key] = None
        if seen[key]:
            _merge(sbom, _from_nvd(v.component_ref, seen[key]))
    return added


# --------------------------------------------------------------------------
# EPSS
# --------------------------------------------------------------------------

def enrich_epss(sbom: Sbom, fetch: Fetcher = fetch_json, log=print) -> int:
    cves = sorted({v.id.upper() for v in sbom.vulnerabilities if v.id.upper().startswith("CVE-")})
    scores: Dict[str, float] = {}
    for start in range(0, len(cves), 50):
        chunk = cves[start:start + 50]
        try:
            result = fetch(f"{EPSS_API}?cve={','.join(chunk)}")
        except Exception as exc:
            log(f"  EPSS: {exc}")
            continue
        for row in result.get("data") or []:
            try:
                scores[row["cve"].upper()] = float(row["epss"])
            except (KeyError, ValueError):
                pass
    for v in sbom.vulnerabilities:
        if v.id.upper() in scores:
            v.epss = scores[v.id.upper()]
    return len(scores)


# --------------------------------------------------------------------------
# Manual additions and summary
# --------------------------------------------------------------------------

def add_manual_cves(sbom: Sbom, pairs: Iterable[str]) -> int:
    """Add CVEs given as 'component-ref=CVE-2021-1234' strings."""
    added = 0
    for pair in pairs:
        ref, _, cve = pair.partition("=")
        ref, cve = ref.strip(), cve.strip().upper()
        if not sbom.component(ref):
            raise ValueError(f"--add-cve {pair!r}: there is no component with Ref ID {ref!r}")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise ValueError(f"--add-cve {pair!r}: {cve!r} is not a CVE ID like CVE-2021-44228")
        if _merge(sbom, Vulnerability(component_ref=ref, id=cve, source="Manual")):
            added += 1
    return added


_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}


def summarize(sbom: Sbom, today: Optional[date] = None) -> Dict[str, Any]:
    today = today or date.today()
    rows, eos_counts, sev_counts = [], {}, {}
    for comp in sbom.components:
        status, days = eos_status(comp, today)
        eos_counts[status] = eos_counts.get(status, 0) + 1
        vulns = [v for v in sbom.vulnerabilities if v.component_ref == comp.ref]
        worst = max((v.severity.lower() for v in vulns if v.severity.lower() in _SEV_ORDER),
                    key=lambda s: _SEV_ORDER[s], default="")
        rows.append({
            "ref": comp.ref, "name": comp.name, "version": comp.version,
            "supplier": comp.supplier, "support_level": comp.support_level,
            "eos_date": comp.eos_date, "eos_status": status, "days_to_eos": days,
            "vulns": len(vulns), "kev": sum(1 for v in vulns if v.kev),
            "worst": worst,
            "open": sum(1 for v in vulns if v.status in ("", "in_triage", "exploitable")),
        })
    for v in sbom.vulnerabilities:
        key = v.severity.lower() if v.severity.lower() in _SEV_ORDER else "unknown"
        sev_counts[key] = sev_counts.get(key, 0) + 1
    return {
        "as_of": today.isoformat(),
        "components": len(sbom.components),
        "vulnerabilities": len(sbom.vulnerabilities),
        "kev": sum(1 for v in sbom.vulnerabilities if v.kev),
        "untriaged": sum(1 for v in sbom.vulnerabilities if v.status in ("", "in_triage")),
        "eos_counts": eos_counts,
        "severity_counts": sev_counts,
        "rows": rows,
    }
