"""Read and write CycloneDX JSON (reads 1.4 - 1.6, writes 1.6).

Where CycloneDX has no native field for something FDA asks for, the value is
stored as a component/vulnerability *property*:

* End-of-support date -> ``cdx:lifecycle:milestone:endOfSupport`` (official
  CycloneDX property taxonomy).
* Level of support, origin, EOS source, KEV and EPSS data -> ``sbomtool:*``
  properties (specific to this learning tool).
"""

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List

from . import __version__
from .model import (
    COMPONENT_TYPES, LIFECYCLE_PHASES, VEX_JUSTIFICATIONS, VEX_STATES, Component,
    Sbom, Vulnerability, ensure_unique_refs, iso_date, now_iso, severity_from_score,
)

P_EOS = "cdx:lifecycle:milestone:endOfSupport"
P_SUPPORT = "sbomtool:supportLevel"
P_ORIGIN = "sbomtool:origin"
P_EOS_SOURCE = "sbomtool:eosSource"
P_KEV = "sbomtool:kev"
P_KEV_ADDED = "sbomtool:kev:dateAdded"
P_KEV_DUE = "sbomtool:kev:dueDate"
P_KEV_RANSOM = "sbomtool:kev:knownRansomwareCampaignUse"
P_EPSS = "sbomtool:epss"
P_NOTES = "sbomtool:notes"

DEVICE_REF = "device"

_HASH_ALGS = {
    "MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384",
    "SHA512": "SHA-512", "SHA3256": "SHA3-256", "SHA3384": "SHA3-384",
    "SHA3512": "SHA3-512", "BLAKE2B256": "BLAKE2b-256", "BLAKE2B384": "BLAKE2b-384",
    "BLAKE2B512": "BLAKE2b-512", "BLAKE3": "BLAKE3",
}
_HASH_LENGTHS = {32, 40, 64, 96, 128}


def normalize_hash_alg(alg: str) -> str:
    return _HASH_ALGS.get(re.sub(r"[^A-Za-z0-9]", "", alg or "").upper(), "")


def _props(obj: Dict[str, Any]) -> Dict[str, str]:
    return {p.get("name", ""): str(p.get("value", "")) for p in obj.get("properties") or []}


def _org_name(value) -> str:
    if isinstance(value, dict):
        return value.get("name", "") or ""
    return value or ""


def _license_text(licenses) -> str:
    out = []
    for entry in licenses or []:
        if "expression" in entry:
            out.append(entry["expression"])
        else:
            lic = entry.get("license") or {}
            out.append(lic.get("id") or lic.get("name") or "")
    return " AND ".join(x for x in out if x) if len(out) > 1 else (out[0] if out else "")


def _flatten(components, parent_ref, nested_deps, out):
    for raw in components or []:
        out.append(raw)
        ref = raw.get("bom-ref")
        if parent_ref and ref:
            nested_deps.setdefault(parent_ref, []).append(ref)
        _flatten(raw.get("components"), ref, nested_deps, out)


def from_cyclonedx(doc: Dict[str, Any]) -> Sbom:
    meta = doc.get("metadata") or {}
    device = meta.get("component") or {}
    sbom = Sbom(
        device_name=device.get("name", ""),
        device_version=device.get("version", ""),
        manufacturer=_org_name(meta.get("manufacturer")) or _org_name(meta.get("manufacture"))
        or _org_name(meta.get("supplier")) or _org_name(device.get("supplier")),
        timestamp=meta.get("timestamp", ""),
        serial=doc.get("serialNumber", ""),
        sbom_version=int(doc.get("version") or 1),
        source_format=f"CycloneDX {doc.get('specVersion', '')}".strip(),
    )
    authors = [a.get("name", "") for a in meta.get("authors") or [] if a.get("name")]
    sbom.author = "; ".join(authors)
    lifecycles = meta.get("lifecycles") or []
    if lifecycles:
        sbom.lifecycle = lifecycles[0].get("phase") or lifecycles[0].get("name", "")
    tools = meta.get("tools") or []
    if isinstance(tools, dict):
        tools = (tools.get("components") or []) + (tools.get("services") or [])
    sbom.tool = "; ".join(
        " ".join(x for x in (t.get("name", ""), t.get("version", "")) if x) for t in tools
    )

    raw_components: List[Dict[str, Any]] = []
    nested: Dict[str, List[str]] = {}
    _flatten(doc.get("components"), None, nested, raw_components)

    raw_to_comp = []
    for raw in raw_components:
        props = _props(raw)
        hashes = raw.get("hashes") or []
        comp = Component(
            ref=raw.get("bom-ref", ""),
            name=raw.get("name", ""),
            version=raw.get("version", "") or "",
            supplier=_org_name(raw.get("supplier")) or _org_name(raw.get("manufacturer"))
            or raw.get("publisher", "") or "",
            type=raw.get("type", "library"),
            origin=props.get(P_ORIGIN, ""),
            purl=raw.get("purl", "") or "",
            cpe=raw.get("cpe", "") or "",
            hash_alg=hashes[0].get("alg", "") if hashes else "",
            hash_value=hashes[0].get("content", "") if hashes else "",
            license=_license_text(raw.get("licenses")),
            description=raw.get("description", "") or "",
            support_level=props.get(P_SUPPORT, ""),
            eos_date=iso_date(props.get(P_EOS, "")),
            eos_source=props.get(P_EOS_SOURCE, ""),
        )
        raw_to_comp.append((raw.get("bom-ref"), comp))
        sbom.components.append(comp)
    ensure_unique_refs(sbom.components)
    by_original_ref = {orig: comp for orig, comp in raw_to_comp if orig}

    device_ref = device.get("bom-ref")
    deps: Dict[str, List[str]] = dict(nested)
    for entry in doc.get("dependencies") or []:
        deps.setdefault(entry.get("ref"), []).extend(entry.get("dependsOn") or [])
    for ref, targets in deps.items():
        resolved = []
        for t in targets:
            target = by_original_ref.get(t)
            if target and target.ref not in resolved:
                resolved.append(target.ref)
        if ref == device_ref and device_ref is not None:
            sbom.device_depends_on = resolved
        elif ref in by_original_ref:
            by_original_ref[ref].depends_on = resolved

    for raw in doc.get("vulnerabilities") or []:
        props = _props(raw)
        rating = _best_rating(raw.get("ratings") or [])
        analysis = raw.get("analysis") or {}
        cwes = raw.get("cwes") or []
        epss = props.get(P_EPSS, "")
        base = dict(
            id=raw.get("id", ""),
            source=(raw.get("source") or {}).get("name", ""),
            description=raw.get("description", "") or "",
            cvss_score=rating.get("score"),
            cvss_vector=rating.get("vector", "") or "",
            severity=rating.get("severity", "") or severity_from_score(rating.get("score")),
            cwe="; ".join(f"CWE-{c}" for c in cwes),
            kev=props.get(P_KEV, "").lower() == "true",
            kev_date_added=props.get(P_KEV_ADDED, ""),
            kev_due_date=props.get(P_KEV_DUE, ""),
            kev_ransomware=props.get(P_KEV_RANSOM, ""),
            epss=float(epss) if _is_number(epss) else None,
            published=iso_date(raw.get("published", "")),
            status=analysis.get("state", ""),
            justification=analysis.get("justification", ""),
            risk_assessment=analysis.get("detail", "") or "",
            risk_controls=raw.get("recommendation", "") or raw.get("workaround", "") or "",
            notes=props.get(P_NOTES, ""),
        )
        affects = [a.get("ref") for a in raw.get("affects") or [] if a.get("ref")] or [""]
        for original in affects:
            comp = by_original_ref.get(original)
            sbom.vulnerabilities.append(
                Vulnerability(component_ref=comp.ref if comp else (original or ""), **base)
            )
    return sbom


def _is_number(text: str) -> bool:
    try:
        float(text)
        return True
    except (TypeError, ValueError):
        return False


def _best_rating(ratings: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not ratings:
        return {}
    cvss = [r for r in ratings if str(r.get("method", "")).startswith("CVSS")]
    pool = cvss or ratings
    return max(pool, key=lambda r: r.get("score") or 0)


def _license_entry(text: str) -> List[Dict[str, Any]]:
    text = text.strip()
    # Free text such as "Commercial EULA" is not a valid SPDX expression.
    looks_like_expression = re.fullmatch(r"[A-Za-z0-9.+\-() :]+", text) and (
        " " not in text or re.search(r"\b(AND|OR|WITH)\b", text)
    )
    if looks_like_expression:
        return [{"expression": text}]
    return [{"license": {"name": text}}]


def _cvss_method(vector: str) -> str:
    if vector.startswith("CVSS:4"):
        return "CVSSv4"
    if vector.startswith("CVSS:3.1"):
        return "CVSSv31"
    if vector.startswith("CVSS:3"):
        return "CVSSv3"
    if vector.startswith("AV:"):
        return "CVSSv2"
    return "other"


def _prop_list(pairs) -> List[Dict[str, str]]:
    return [{"name": k, "value": str(v)} for k, v in pairs if v not in ("", None)]


def to_cyclonedx(sbom: Sbom) -> Dict[str, Any]:
    ensure_unique_refs(sbom.components)
    refs = {c.ref for c in sbom.components}
    device_ref = DEVICE_REF
    while device_ref in refs:
        device_ref += "-root"

    serial = sbom.serial if re.fullmatch(
        r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
        sbom.serial or "") else f"urn:uuid:{uuid.uuid4()}"

    metadata: Dict[str, Any] = {
        "timestamp": sbom.timestamp or now_iso(),
        "tools": {"components": [
            {"type": "application", "name": "sbomtool", "version": __version__}
        ]},
        "component": {
            "type": "device",
            "bom-ref": device_ref,
            "name": sbom.device_name or "Unnamed device",
        },
    }
    if sbom.lifecycle in LIFECYCLE_PHASES:
        metadata["lifecycles"] = [{"phase": sbom.lifecycle}]
    elif sbom.lifecycle:
        metadata["lifecycles"] = [{"name": sbom.lifecycle}]
    if sbom.device_version:
        metadata["component"]["version"] = sbom.device_version
    if sbom.author:
        metadata["authors"] = [{"name": a.strip()} for a in sbom.author.split(";") if a.strip()]
    if sbom.manufacturer:
        metadata["manufacturer"] = {"name": sbom.manufacturer}
        metadata["supplier"] = {"name": sbom.manufacturer}

    components = []
    for c in sbom.components:
        item: Dict[str, Any] = {
            "type": c.type if c.type in COMPONENT_TYPES else "library",
            "bom-ref": c.ref,
            "name": c.name,
        }
        if c.version:
            item["version"] = c.version
        if c.supplier:
            item["supplier"] = {"name": c.supplier}
        if c.description:
            item["description"] = c.description
        alg = normalize_hash_alg(c.hash_alg)
        value = (c.hash_value or "").strip().lower()
        if alg and re.fullmatch(r"[0-9a-f]+", value) and len(value) in _HASH_LENGTHS:
            item["hashes"] = [{"alg": alg, "content": value}]
        if c.license:
            item["licenses"] = _license_entry(c.license)
        if c.cpe:
            item["cpe"] = c.cpe
        if c.purl:
            item["purl"] = c.purl
        props = _prop_list([
            (P_SUPPORT, c.support_level), (P_EOS, c.eos_date),
            (P_EOS_SOURCE, c.eos_source), (P_ORIGIN, c.origin),
        ])
        if props:
            item["properties"] = props
        components.append(item)

    dependencies = [{"ref": device_ref,
                     "dependsOn": [r for r in sbom.top_level_refs() if r in refs]}]
    for c in sbom.components:
        dependencies.append({"ref": c.ref, "dependsOn": [r for r in c.depends_on if r in refs]})

    doc: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": sbom.sbom_version or 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }

    vulns = []
    for v in sbom.vulnerabilities:
        if not v.id:
            continue
        item = {"id": v.id}
        if v.source:
            item["source"] = {"name": v.source}
        rating: Dict[str, Any] = {}
        if v.cvss_score is not None:
            rating["score"] = v.cvss_score
        severity = (v.severity or severity_from_score(v.cvss_score)).lower()
        if severity in ("critical", "high", "medium", "low", "info", "none", "unknown"):
            rating["severity"] = severity
        if v.cvss_vector:
            rating["method"] = _cvss_method(v.cvss_vector)
            rating["vector"] = v.cvss_vector
        if rating:
            item["ratings"] = [rating]
        cwes = [int(n) for n in re.findall(r"(\d+)", v.cwe or "")]
        if cwes:
            item["cwes"] = cwes
        if v.description:
            item["description"] = v.description
        if v.risk_controls:
            item["recommendation"] = v.risk_controls
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v.published or ""):
            item["published"] = v.published + "T00:00:00Z"
        analysis: Dict[str, Any] = {}
        if v.status in VEX_STATES:
            analysis["state"] = v.status
        if v.justification in VEX_JUSTIFICATIONS:
            analysis["justification"] = v.justification
        if v.risk_assessment:
            analysis["detail"] = v.risk_assessment
        if analysis:
            item["analysis"] = analysis
        if v.component_ref in refs:
            item["affects"] = [{"ref": v.component_ref}]
        props = _prop_list([
            (P_KEV, "true" if v.kev else ""), (P_KEV_ADDED, v.kev_date_added),
            (P_KEV_DUE, v.kev_due_date), (P_KEV_RANSOM, v.kev_ransomware),
            (P_EPSS, v.epss), (P_NOTES, v.notes),
        ])
        if props:
            item["properties"] = props
        vulns.append(item)
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc
