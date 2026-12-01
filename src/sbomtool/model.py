"""Format-neutral data model shared by the CycloneDX, SPDX and Excel code."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import List, Optional

# FDA's premarket cybersecurity guidance gives these three examples of a
# component's "software level of support". "Unknown" is added so a student can
# record honestly that they have not found out yet.
SUPPORT_LEVELS = ["Actively maintained", "No longer maintained", "Abandoned", "Unknown"]

# Section 524B(b)(3) says the SBOM covers "commercial, open-source, and
# off-the-shelf software components". "In-house" covers the manufacturer's own code.
ORIGINS = ["Open source", "Commercial", "Off-the-shelf", "In-house", "Unknown"]

COMPONENT_TYPES = [
    "application", "framework", "library", "container", "platform",
    "operating-system", "device", "device-driver", "firmware", "file",
]

# CycloneDX "impact analysis state" values (the VEX status of a vulnerability).
VEX_STATES = [
    "in_triage", "exploitable", "not_affected", "resolved",
    "resolved_with_pedigree", "false_positive",
]

VEX_JUSTIFICATIONS = [
    "code_not_present", "code_not_reachable", "requires_configuration",
    "requires_dependency", "requires_environment", "protected_by_compiler",
    "protected_at_runtime", "protected_at_perimeter",
    "protected_by_mitigating_control",
]

LIFECYCLE_PHASES = [
    "design", "pre-build", "build", "post-build", "operations", "discovery",
    "decommission",
]

SEVERITIES = ["critical", "high", "medium", "low", "none", "unknown"]


@dataclass
class Component:
    ref: str
    name: str
    version: str = ""
    supplier: str = ""
    type: str = "library"
    origin: str = ""
    purl: str = ""
    cpe: str = ""
    hash_alg: str = ""
    hash_value: str = ""
    license: str = ""
    description: str = ""
    depends_on: List[str] = field(default_factory=list)
    support_level: str = ""
    eos_date: str = ""          # ISO date, YYYY-MM-DD
    eos_source: str = ""        # where the support/EOS information came from


@dataclass
class Vulnerability:
    component_ref: str
    id: str
    source: str = ""
    description: str = ""
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    severity: str = ""
    cwe: str = ""
    kev: bool = False
    kev_date_added: str = ""
    kev_due_date: str = ""
    kev_ransomware: str = ""
    epss: Optional[float] = None
    published: str = ""
    status: str = ""            # one of VEX_STATES
    justification: str = ""     # one of VEX_JUSTIFICATIONS
    risk_assessment: str = ""   # safety and security risk assessment
    risk_controls: str = ""     # risk controls / mitigations / remediation
    notes: str = ""


@dataclass
class Sbom:
    device_name: str = ""
    device_version: str = ""
    manufacturer: str = ""
    author: str = ""
    timestamp: str = ""
    serial: str = ""
    sbom_version: int = 1
    lifecycle: str = ""
    tool: str = ""
    source_format: str = ""
    device_depends_on: List[str] = field(default_factory=list)
    components: List[Component] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)

    def component(self, ref: str) -> Optional[Component]:
        for c in self.components:
            if c.ref == ref:
                return c
        return None

    def top_level_refs(self) -> List[str]:
        """Components the device depends on directly.

        If the author did not say, assume every component that no other
        component depends on is a direct dependency of the device.
        """
        if self.device_depends_on:
            return list(self.device_depends_on)
        children = {d for c in self.components for d in c.depends_on}
        return [c.ref for c in self.components if c.ref not in children]


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_DATE_FORMATS = ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d-%b-%Y", "%B %d, %Y", "%Y%m%d")


def parse_date(value) -> Optional[date]:
    """Best-effort conversion of a cell/JSON value to a date. None if not a date."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ]", text)
    if m:
        text = m.group(1)
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            pass
    return None


def iso_date(value) -> str:
    """Return YYYY-MM-DD when the value is a recognisable date, else the raw text."""
    d = parse_date(value)
    if d:
        return d.isoformat()
    return "" if value is None else str(value).strip()


def safe_ref(text: str) -> str:
    """Make an identifier that is legal as both a bom-ref and an SPDXID suffix."""
    cleaned = re.sub(r"[^A-Za-z0-9.-]+", "-", text or "").strip("-")
    return cleaned or "component"


def ensure_unique_refs(components: List[Component]) -> None:
    """Fill in missing refs and make duplicates unique (in place)."""
    seen = set()
    for c in components:
        base = c.ref.strip() if c.ref else safe_ref(f"{c.name}-{c.version}" if c.version else c.name)
        ref, n = base, 2
        while ref in seen:
            ref = f"{base}-{n}"
            n += 1
        c.ref = ref
        seen.add(ref)


def severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return ""
    if score == 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"
