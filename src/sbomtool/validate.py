"""A teaching "gap check": compares an SBOM with what FDA's premarket
cybersecurity guidance and the SBOM minimum elements ask for.

This is a study aid. Passing it does NOT mean an SBOM is acceptable to FDA.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import List, Optional

from .model import SUPPORT_LEVELS, VEX_STATES, Sbom
from .sca import EOS_BAD_DATE, EOS_PAST, EOS_SOON, EOS_UNSUPPORTED, eos_status

NTIA = "NTIA minimum elements (2021)"
CISA = "CISA minimum elements (2026)"
FDA = "FDA premarket cybersecurity guidance - SBOM / 524B(b)(3)"
FDA_VULN = "FDA premarket cybersecurity guidance - known vulnerabilities"


@dataclass
class Finding:
    severity: str   # High / Medium / Info
    item: str       # which component or field
    message: str
    reference: str


def gap_check(sbom: Sbom, today: Optional[date] = None) -> List[Finding]:
    out: List[Finding] = []
    add = lambda sev, item, msg, ref: out.append(Finding(sev, item, msg, ref))

    if not sbom.author:
        add("High", "SBOM Info", "No SBOM author recorded.", NTIA)
    if not sbom.timestamp:
        add("High", "SBOM Info", "No SBOM timestamp recorded.", NTIA)
    if not sbom.device_name:
        add("High", "SBOM Info", "No device / product name recorded.", NTIA)
    if not sbom.device_version:
        add("Medium", "SBOM Info", "No device software version recorded.", NTIA)
    if not sbom.manufacturer:
        add("Medium", "SBOM Info", "No device manufacturer recorded.", NTIA)
    if not sbom.lifecycle:
        add("Info", "SBOM Info", "No generation context (lifecycle phase) recorded.", CISA)
    if not sbom.components:
        add("High", "Components", "The SBOM lists no components.", FDA)

    refs = {c.ref for c in sbom.components}
    any_dependency = any(c.depends_on for c in sbom.components) or bool(sbom.device_depends_on)
    if sbom.components and not any_dependency:
        add("Medium", "Components",
            "No dependency relationships recorded; every component is treated as a "
            "direct dependency of the device.", NTIA)

    for c in sbom.components:
        label = f"{c.name or '(unnamed)'} {c.version}".strip()
        if not c.name:
            add("High", c.ref, "Component has no name.", NTIA)
        if not c.version:
            add("High", label, "No version.", NTIA)
        if not c.supplier:
            add("High", label, "No supplier name.", NTIA)
        if not (c.purl or c.cpe):
            add("Medium", label,
                "No machine-processable identifier (purl or CPE); automated "
                "vulnerability matching will not work for this component.", NTIA)
        for dep in c.depends_on:
            if dep not in refs:
                add("Medium", label, f"Depends on unknown Ref ID '{dep}'.", NTIA)
        if not c.hash_value:
            add("Info", label, "No component hash.", CISA)
        if not c.license:
            add("Info", label, "No license.", CISA)

        if not c.support_level or c.support_level == "Unknown":
            add("High", label,
                "No software level of support (e.g. actively maintained, no longer "
                "maintained, abandoned).", FDA)
        elif c.support_level not in SUPPORT_LEVELS:
            add("Info", label, f"Non-standard level of support '{c.support_level}'.", FDA)
        status, days = eos_status(c, today)
        if not c.eos_date and not c.eos_source:
            add("High", label,
                "No end-of-support date. If it truly cannot be obtained, FDA expects a "
                "justification - record it in 'EOS Source / Justification'.", FDA)
        elif not c.eos_date:
            add("Medium", label,
                "No end-of-support date (a source / justification note is present).", FDA)
        if status == EOS_BAD_DATE:
            add("High", label, f"End-of-support date '{c.eos_date}' is not a date (use YYYY-MM-DD).", FDA)
        elif status == EOS_PAST:
            add("High", label,
                f"Past end of support since {c.eos_date} ({-days} days). Document the risk "
                "and the plan (upgrade, replace or compensating controls).", FDA)
        elif status == EOS_UNSUPPORTED:
            add("High", label, f"Marked '{c.support_level}': unsupported software in the device.", FDA)
        elif status == EOS_SOON:
            add("Medium", label,
                f"End of support in {days} days ({c.eos_date}); compare with the device's "
                "expected service life.", FDA)

    for v in sbom.vulnerabilities:
        comp = sbom.component(v.component_ref)
        label = f"{v.id} in {comp.name if comp else v.component_ref or '(no component)'}"
        if not comp:
            add("Medium", v.id, f"Vulnerability points at unknown Ref ID '{v.component_ref}'.", FDA_VULN)
        if v.status and v.status not in VEX_STATES:
            add("Info", label, f"Unrecognised analysis status '{v.status}'.", FDA_VULN)
        assessed = bool(v.risk_assessment.strip())
        if v.kev and not assessed:
            add("High", label,
                "Listed in the CISA Known Exploited Vulnerabilities catalog and has no "
                "safety and security risk assessment.", FDA_VULN)
        elif not assessed:
            add("Medium", label, "No safety and security risk assessment recorded.", FDA_VULN)
        if v.status == "exploitable" and not v.risk_controls.strip():
            add("High" if v.kev else "Medium", label,
                "Assessed as exploitable but no risk controls / remediation recorded.", FDA_VULN)
        if v.status == "not_affected" and not (v.justification or assessed):
            add("Medium", label, "Marked not affected without a justification.", FDA_VULN)

    order = {"High": 0, "Medium": 1, "Info": 2}
    out.sort(key=lambda f: order.get(f.severity, 3))
    return out
