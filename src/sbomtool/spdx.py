"""Read and write SPDX 2.3 JSON.

SPDX 2.3 has a native end-of-support field for packages (``validUntilDate``).
The level of support and origin are stored as package annotations, and CVEs are
kept only as ``SECURITY / advisory`` external references - use CycloneDX if you
need to carry the full vulnerability analysis (VEX) in a machine-readable file.
"""

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List

from . import __version__
from .model import (
    Component, Sbom, Vulnerability, ensure_unique_refs, iso_date, now_iso, safe_ref,
)

A_SUPPORT = "sbomtool:supportLevel="
A_ORIGIN = "sbomtool:origin="
A_EOS_SOURCE = "sbomtool:eosSource="
A_LICENSE = "sbomtool:licenseText="

_PURPOSE_TO_TYPE = {
    "APPLICATION": "application", "FRAMEWORK": "framework", "LIBRARY": "library",
    "CONTAINER": "container", "OPERATING-SYSTEM": "operating-system",
    "DEVICE": "device", "FIRMWARE": "firmware", "FILE": "file",
}
_TYPE_TO_PURPOSE = {v: k for k, v in _PURPOSE_TO_TYPE.items()}
_TYPE_TO_PURPOSE.update({"platform": "OTHER", "device-driver": "OTHER"})

_SPDX_ALGS = {"MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
              "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE2b-256", "BLAKE2b-384",
              "BLAKE2b-512", "BLAKE3"}


def _strip_actor(text: str) -> str:
    if not text or text == "NOASSERTION":
        return ""
    return re.sub(r"^(Organization|Person|Tool):\s*", "", text).strip()


def _no_assert(text: str) -> str:
    return "" if text in (None, "NOASSERTION", "NONE") else text


def _spdx_alg(alg: str) -> str:
    compact = re.sub(r"[^A-Za-z0-9]", "", alg or "").upper()
    for known in _SPDX_ALGS:
        if re.sub(r"[^A-Za-z0-9]", "", known).upper() == compact:
            return known
    return ""


def from_spdx(doc: Dict[str, Any]) -> Sbom:
    info = doc.get("creationInfo") or {}
    creators = info.get("creators") or []
    sbom = Sbom(
        timestamp=info.get("created", ""),
        serial=doc.get("documentNamespace", ""),
        source_format=doc.get("spdxVersion", "SPDX"),
        author="; ".join(_strip_actor(c) for c in creators if not c.startswith("Tool:")),
        tool="; ".join(_strip_actor(c) for c in creators if c.startswith("Tool:")),
    )

    relationships = doc.get("relationships") or []
    described = set(doc.get("documentDescribes") or [])
    for rel in relationships:
        if rel.get("relationshipType") == "DESCRIBES" and rel.get("spdxElementId") == "SPDXRef-DOCUMENT":
            described.add(rel.get("relatedSpdxElement"))

    packages = doc.get("packages") or []
    # The described package is the device itself when there are other packages.
    device_id = None
    if len(packages) > 1:
        for pkg in packages:
            if pkg.get("SPDXID") in described:
                device_id = pkg.get("SPDXID")
                sbom.device_name = pkg.get("name", "")
                sbom.device_version = pkg.get("versionInfo", "") or ""
                sbom.manufacturer = _strip_actor(pkg.get("supplier", "")) or _strip_actor(
                    pkg.get("originator", ""))
                break
    if not sbom.device_name:
        sbom.device_name = doc.get("name", "")

    by_id: Dict[str, Component] = {}
    for pkg in packages:
        spdx_id = pkg.get("SPDXID", "")
        if spdx_id == device_id:
            continue
        notes = {}
        for ann in pkg.get("annotations") or []:
            comment = ann.get("comment", "")
            for key in (A_SUPPORT, A_ORIGIN, A_EOS_SOURCE, A_LICENSE):
                if comment.startswith(key):
                    notes[key] = comment[len(key):]
        purl = cpe = ""
        cves: List[str] = []
        for ref in pkg.get("externalRefs") or []:
            rtype, loc = ref.get("referenceType", ""), ref.get("referenceLocator", "")
            if rtype == "purl":
                purl = loc
            elif rtype in ("cpe23Type", "cpe22Type") and not cpe:
                cpe = loc
            elif rtype == "advisory":
                m = re.search(r"(CVE-\d{4}-\d+|GHSA-[\w-]+)", loc, re.I)
                cves.append(m.group(1).upper() if m and m.group(1).upper().startswith("CVE") else (m.group(1) if m else loc))
        checksums = pkg.get("checksums") or []
        license_text = (_no_assert(pkg.get("licenseDeclared", ""))
                        or _no_assert(pkg.get("licenseConcluded", ""))
                        or notes.get(A_LICENSE, ""))
        comp = Component(
            ref=re.sub(r"^SPDXRef-", "", spdx_id),
            name=pkg.get("name", ""),
            version=pkg.get("versionInfo", "") or "",
            supplier=_strip_actor(pkg.get("supplier", "")) or _strip_actor(pkg.get("originator", "")),
            type=_PURPOSE_TO_TYPE.get(pkg.get("primaryPackagePurpose", ""), "library"),
            origin=notes.get(A_ORIGIN, ""),
            purl=purl,
            cpe=cpe,
            hash_alg=checksums[0].get("algorithm", "") if checksums else "",
            hash_value=checksums[0].get("checksumValue", "") if checksums else "",
            license=license_text,
            description=pkg.get("description", "") or pkg.get("summary", "") or "",
            support_level=notes.get(A_SUPPORT, ""),
            eos_date=iso_date(pkg.get("validUntilDate", "")),
            eos_source=notes.get(A_EOS_SOURCE, ""),
        )
        sbom.components.append(comp)
        by_id[spdx_id] = comp
        comp._cves = cves  # type: ignore[attr-defined]
    ensure_unique_refs(sbom.components)

    def link(parent_id, child_id):
        child = by_id.get(child_id)
        if not child:
            return
        if parent_id == device_id and device_id is not None:
            if child.ref not in sbom.device_depends_on:
                sbom.device_depends_on.append(child.ref)
        elif parent_id in by_id and child.ref not in by_id[parent_id].depends_on:
            by_id[parent_id].depends_on.append(child.ref)

    for rel in relationships:
        a, b, kind = rel.get("spdxElementId"), rel.get("relatedSpdxElement"), rel.get("relationshipType")
        if kind in ("DEPENDS_ON", "CONTAINS", "STATIC_LINK", "DYNAMIC_LINK"):
            link(a, b)
        elif kind in ("DEPENDENCY_OF", "CONTAINED_BY"):
            link(b, a)

    for comp in sbom.components:
        for cve in getattr(comp, "_cves", []):
            sbom.vulnerabilities.append(Vulnerability(component_ref=comp.ref, id=cve))
        if hasattr(comp, "_cves"):
            del comp._cves
    return sbom


def _is_spdx_expression(text: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9.+\-() :]+", text)) and (
        " " not in text or bool(re.search(r"\b(AND|OR|WITH)\b", text)))


def to_spdx(sbom: Sbom) -> Dict[str, Any]:
    ensure_unique_refs(sbom.components)
    created = sbom.timestamp if re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", sbom.timestamp or "") else now_iso()

    ids: Dict[str, str] = {}
    used = {"SPDXRef-DOCUMENT", "SPDXRef-device"}
    for c in sbom.components:
        base = "SPDXRef-" + safe_ref(c.ref)
        spdx_id, n = base, 2
        while spdx_id in used:
            spdx_id = f"{base}-{n}"
            n += 1
        used.add(spdx_id)
        ids[c.ref] = spdx_id

    creators = [f"Tool: sbomtool-{__version__}"]
    for a in (sbom.author or "").split(";"):
        if a.strip():
            creators.append(f"Organization: {a.strip()}")

    def annotation(text: str) -> Dict[str, str]:
        return {"annotationDate": created, "annotationType": "OTHER",
                "annotator": f"Tool: sbomtool-{__version__}", "comment": text}

    device_pkg: Dict[str, Any] = {
        "SPDXID": "SPDXRef-device",
        "name": sbom.device_name or "Unnamed device",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "DEVICE",
        "supplier": f"Organization: {sbom.manufacturer}" if sbom.manufacturer else "NOASSERTION",
    }
    if sbom.device_version:
        device_pkg["versionInfo"] = sbom.device_version
    packages = [device_pkg]

    vulns_by_ref: Dict[str, List[str]] = {}
    for v in sbom.vulnerabilities:
        if v.id and v.id not in vulns_by_ref.setdefault(v.component_ref, []):
            vulns_by_ref[v.component_ref].append(v.id)

    for c in sbom.components:
        pkg: Dict[str, Any] = {
            "SPDXID": ids[c.ref],
            "name": c.name,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": c.license if c.license and _is_spdx_expression(c.license) else "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "supplier": f"Organization: {c.supplier}" if c.supplier else "NOASSERTION",
            "primaryPackagePurpose": _TYPE_TO_PURPOSE.get(c.type, "LIBRARY"),
        }
        if c.version:
            pkg["versionInfo"] = c.version
        if c.description:
            pkg["description"] = c.description
        alg = _spdx_alg(c.hash_alg)
        value = (c.hash_value or "").strip().lower()
        if alg and re.fullmatch(r"[0-9a-f]+", value):
            pkg["checksums"] = [{"algorithm": alg, "checksumValue": value}]
        refs = []
        if c.purl:
            refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                         "referenceLocator": c.purl})
        if c.cpe:
            refs.append({"referenceCategory": "SECURITY",
                         "referenceType": "cpe23Type" if c.cpe.startswith("cpe:2.3") else "cpe22Type",
                         "referenceLocator": c.cpe})
        for vid in vulns_by_ref.get(c.ref, []):
            url = (f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.upper().startswith("CVE-")
                   else f"https://osv.dev/vulnerability/{vid}")
            refs.append({"referenceCategory": "SECURITY", "referenceType": "advisory",
                         "referenceLocator": url})
        if refs:
            pkg["externalRefs"] = refs
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", c.eos_date or ""):
            pkg["validUntilDate"] = c.eos_date + "T00:00:00Z"
        annotations = []
        if c.support_level:
            annotations.append(annotation(A_SUPPORT + c.support_level))
        if c.origin:
            annotations.append(annotation(A_ORIGIN + c.origin))
        if c.eos_source:
            annotations.append(annotation(A_EOS_SOURCE + c.eos_source))
        if c.license and pkg["licenseDeclared"] == "NOASSERTION":
            annotations.append(annotation(A_LICENSE + c.license))
        if annotations:
            pkg["annotations"] = annotations
        packages.append(pkg)

    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": "SPDXRef-device"}]
    for ref in sbom.top_level_refs():
        if ref in ids:
            relationships.append({"spdxElementId": "SPDXRef-device",
                                  "relationshipType": "DEPENDS_ON",
                                  "relatedSpdxElement": ids[ref]})
    for c in sbom.components:
        for dep in c.depends_on:
            if dep in ids:
                relationships.append({"spdxElementId": ids[c.ref],
                                      "relationshipType": "DEPENDS_ON",
                                      "relatedSpdxElement": ids[dep]})

    namespace = sbom.serial if (sbom.serial or "").startswith("http") else (
        f"https://example.org/spdx/{safe_ref(sbom.device_name or 'device')}-{uuid.uuid4()}")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{sbom.device_name or 'Unnamed device'} SBOM",
        "documentNamespace": namespace,
        "creationInfo": {"created": created, "creators": creators},
        "packages": packages,
        "relationships": relationships,
    }
