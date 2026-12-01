"""Command line interface: ``sbomtool <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import DISCLAIMER, __version__
from . import sca
from .cyclonedx import from_cyclonedx, to_cyclonedx
from .excel import read_workbook, write_workbook
from .model import Component, Sbom, now_iso
from .spdx import from_spdx, to_spdx
from .validate import gap_check


def load(path: str) -> Sbom:
    """Load an SBOM from .xlsx, CycloneDX JSON or SPDX JSON (detected automatically)."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"{path}: file not found")
    if p.suffix.lower() in (".xlsx", ".xlsm"):
        return read_workbook(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError(
            f"{path}: not valid JSON. This tool reads CycloneDX JSON, SPDX 2.x JSON and its "
            "own .xlsx workbook (XML and tag-value SBOMs are not supported).")
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
        return from_cyclonedx(doc)
    if isinstance(doc, dict) and str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        return from_spdx(doc)
    if isinstance(doc, dict) and "@context" in doc and "@graph" in doc:
        raise ValueError(f"{path}: looks like SPDX 3 (JSON-LD), which this tool does not read yet.")
    raise ValueError(f"{path}: JSON is neither CycloneDX ('bomFormat') nor SPDX 2.x ('spdxVersion').")


def _print_findings(findings) -> None:
    if not findings:
        print("Gap check: nothing found by this simple check.")
        return
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print("Gap check: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    for f in findings:
        print(f"  [{f.severity:<6}] {f.item}: {f.message}")


def cmd_to_excel(args) -> int:
    sbom = load(args.input)
    out = args.output or str(Path(args.input).with_suffix(".xlsx"))
    write_workbook(sbom, out)
    print(f"Wrote {out}: {len(sbom.components)} components, "
          f"{len(sbom.vulnerabilities)} vulnerabilities (from {sbom.source_format or 'Excel'})")
    return 0


def cmd_to_sbom(args) -> int:
    sbom = load(args.input)
    if not sbom.timestamp:
        sbom.timestamp = now_iso()
    if args.format == "spdx":
        doc, suffix = to_spdx(sbom), ".spdx.json"
    else:
        doc, suffix = to_cyclonedx(sbom), ".cdx.json"
    out = args.output or str(Path(args.input).with_suffix("")) + suffix
    Path(out).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out}: {doc.get('specVersion') and 'CycloneDX ' + doc['specVersion'] or doc['spdxVersion']}, "
          f"{len(sbom.components)} components")
    if args.format == "spdx" and sbom.vulnerabilities:
        print("Note: SPDX 2.3 output keeps CVE IDs as advisory links only. Use "
              "--format cyclonedx to keep the full vulnerability analysis.")
    high = sum(1 for f in gap_check(sbom) if f.severity == "High")
    if high:
        print(f"Gap check: {high} high-priority gap(s). Run 'sbomtool check {args.input}' for details.")
    return 0


def template_sbom(example: bool = False) -> Sbom:
    """A blank SBOM for the hand-fill template, optionally with two example rows."""
    sbom = Sbom(sbom_version=1, lifecycle="build")
    if example:
        sbom.device_name, sbom.device_version = "Example Infusion Pump", "1.0.0"
        sbom.manufacturer = sbom.author = "Example Medical Inc."
        sbom.components = [
            Component(ref="pump-app", name="pump-control-app", version="1.0.0",
                      supplier="Example Medical Inc.", type="application", origin="In-house",
                      depends_on=["openssl"], support_level="Actively maintained",
                      eos_date="2035-12-31", eos_source="Device service-life plan"),
            Component(ref="openssl", name="openssl", version="3.0.13",
                      supplier="OpenSSL Software Foundation", origin="Open source",
                      purl="pkg:generic/openssl@3.0.13",
                      cpe="cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
                      license="Apache-2.0", support_level="Actively maintained",
                      eos_date="2026-09-07", eos_source="openssl.org release strategy (3.0 LTS)"),
        ]
    return sbom


def cmd_template(args) -> int:
    sbom = template_sbom(args.example)
    write_workbook(sbom, args.output)
    print(f"Wrote {args.output}. Fill in 'SBOM Info' and 'Components', then run:\n"
          f"  sbomtool to-sbom {args.output}")
    return 0


def cmd_sca(args) -> int:
    sbom = load(args.input)
    online = args.online
    if args.add_cve:
        print(f"Added {sca.add_manual_cves(sbom, args.add_cve)} CVE(s) by hand")
    if online or args.eol:
        print("Looking up end-of-support dates on endoflife.date ...")
        print(f"  filled {sca.enrich_eos(sbom)} blank end-of-support date(s)")
    if online or args.osv:
        print("Looking up vulnerabilities on OSV.dev (by purl) ...")
        try:
            print(f"  added {sca.enrich_osv(sbom)} finding(s)")
        except Exception as exc:
            print(f"  OSV look-up failed: {exc}")
    if args.nvd:
        print("Looking up vulnerabilities on the NVD (by CPE; slow without NVD_API_KEY) ...")
        print(f"  added {sca.enrich_nvd(sbom)} finding(s)")
    if online or args.kev or args.kev_file:
        print("Checking CVEs against the CISA Known Exploited Vulnerabilities catalog ...")
        try:
            kev = sca.load_kev(args.kev_file)
            print(f"  {sca.apply_kev(sbom, kev)} of {len(sbom.vulnerabilities)} listed "
                  f"vulnerabilities are in KEV ({len(kev)} entries in catalog)")
        except Exception as exc:
            print(f"  KEV check failed: {exc}")
    if online or args.epss:
        print("Fetching EPSS scores ...")
        print(f"  scored {sca.enrich_epss(sbom)} CVE(s)")

    findings = gap_check(sbom)
    summary = sca.summarize(sbom)
    stem = Path(args.input).name.split(".")[0]
    out = args.output or str(Path(args.input).with_name(stem + "-sca.xlsx"))
    write_workbook(sbom, out, summary=summary, findings=findings)
    print(f"\nWrote {out}")
    print(f"  {summary['components']} components, {summary['vulnerabilities']} vulnerabilities, "
          f"{summary['kev']} in CISA KEV, {summary['untriaged']} not yet triaged")
    for status, count in summary["eos_counts"].items():
        print(f"  {count} component(s): {status}")
    high = sum(1 for f in findings if f.severity == "High")
    print(f"  {len(findings)} gap-check finding(s), {high} high - see the 'FDA Gap Check' sheet")
    return 0


def cmd_check(args) -> int:
    sbom = load(args.input)
    findings = gap_check(sbom)
    if args.high_only:
        findings = [f for f in findings if f.severity == "High"]
    _print_findings(findings)
    return 1 if any(f.severity == "High" for f in findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbomtool",
        description="Educational SBOM <-> Excel converter and software composition analysis helper.",
        epilog=DISCLAIMER)
    parser.add_argument("--version", action="version", version=f"sbomtool {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("to-excel", help="machine-readable SBOM (CycloneDX / SPDX JSON) -> Excel")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_to_excel)

    p = sub.add_parser("to-sbom", help="Excel workbook -> machine-readable SBOM")
    p.add_argument("input", help="workbook (.xlsx); a JSON SBOM also works, to convert between formats")
    p.add_argument("-o", "--output")
    p.add_argument("-f", "--format", choices=["cyclonedx", "spdx"], default="cyclonedx",
                   help="cyclonedx = CycloneDX 1.6 JSON (default), spdx = SPDX 2.3 JSON")
    p.set_defaults(func=cmd_to_sbom)

    p = sub.add_parser("template", help="write a blank workbook to fill in by hand")
    p.add_argument("-o", "--output", default="sbom-template.xlsx")
    p.add_argument("--example", action="store_true", help="include two example rows")
    p.set_defaults(func=cmd_template)

    p = sub.add_parser(
        "sca", help="build a separate software composition analysis workbook",
        description="Reads an SBOM (JSON or workbook) and writes a separate SCA workbook with "
                    "end-of-support status, vulnerabilities, KEV flags and a gap check. Without "
                    "any look-up option it works fully offline on what is already in the file.")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("--add-cve", action="append", metavar="REF=CVE-ID", default=[],
                   help="add a CVE to a component by hand (repeatable)")
    p.add_argument("--online", action="store_true",
                   help="shortcut for --eol --osv --kev --epss")
    p.add_argument("--kev", action="store_true", help="flag CVEs in the CISA KEV catalog (downloads it)")
    p.add_argument("--kev-file", metavar="JSON", help="use a KEV catalog you downloaded yourself (offline)")
    p.add_argument("--osv", action="store_true", help="find vulnerabilities on OSV.dev using purls")
    p.add_argument("--nvd", action="store_true", help="find vulnerabilities on the NVD using CPEs (slow)")
    p.add_argument("--epss", action="store_true", help="add EPSS exploit-probability scores")
    p.add_argument("--eol", action="store_true", help="fill blank end-of-support dates from endoflife.date")
    p.set_defaults(func=cmd_sca)

    p = sub.add_parser("check", help="print the FDA / minimum-elements gap check")
    p.add_argument("input")
    p.add_argument("--high-only", action="store_true")
    p.set_defaults(func=cmd_check)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
