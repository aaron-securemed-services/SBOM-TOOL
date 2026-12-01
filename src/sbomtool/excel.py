"""Read and write the sbomtool Excel workbook.

One workbook layout is used everywhere, so a file produced by any command can
be edited in Excel and fed back into any other command:

* ``Start Here``      - disclaimer and instructions (ignored when reading)
* ``SBOM Info``       - facts about the SBOM document and the device
* ``Components``      - one row per software component
* ``Vulnerabilities`` - one row per vulnerability per component (the SCA)
* ``SCA Summary`` / ``FDA Gap Check`` - written by ``sbomtool sca`` (ignored when reading)
"""

from __future__ import annotations

from datetime import date
from typing import Any, Dict, List, Optional

from openpyxl import Workbook, load_workbook
from openpyxl.formatting.rule import CellIsRule, FormulaRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from . import DISCLAIMER, __version__
from .model import (
    COMPONENT_TYPES, LIFECYCLE_PHASES, ORIGINS, SUPPORT_LEVELS, VEX_JUSTIFICATIONS,
    VEX_STATES, Component, Sbom, Vulnerability, ensure_unique_refs, iso_date, parse_date,
)
from .sca import EOS_BAD_DATE, EOS_OK, EOS_PAST, EOS_SOON, EOS_UNKNOWN, EOS_UNSUPPORTED

SHEET_START, SHEET_INFO, SHEET_COMP, SHEET_VULN = "Start Here", "SBOM Info", "Components", "Vulnerabilities"
SHEET_SUMMARY, SHEET_GAP = "SCA Summary", "FDA Gap Check"
EXTRA_ROWS = 200  # blank, ready-to-fill rows (with drop-downs) below the data

# (header, attribute or None for computed columns, width, help text)
COMPONENT_COLUMNS = [
    ("Ref ID", "ref", 22, "Short unique ID for this row. Other rows point at it."),
    ("Component Name", "name", 26, "Minimum element."),
    ("Version", "version", 14, "Minimum element."),
    ("Supplier", "supplier", 24, "Who makes/maintains the component. Minimum element."),
    ("Type", "type", 16, "library, operating-system, firmware, application ..."),
    ("Origin", "origin", 14, "Open source / Commercial / Off-the-shelf / In-house (524B(b)(3))."),
    ("PURL", "purl", 38, "Package URL - unique identifier used by OSV and most scanners."),
    ("CPE", "cpe", 38, "CPE 2.3 name - unique identifier used by the NVD."),
    ("Hash Algorithm", "hash_alg", 14, "e.g. SHA-256"),
    ("Hash Value", "hash_value", 30, "Hex digest of the component as shipped."),
    ("License", "license", 18, "SPDX license ID or expression where possible."),
    ("Depends On", "depends_on", 28, "Ref IDs this component uses, separated by ';'."),
    ("Level of Support", "support_level", 20, "FDA: actively maintained / no longer maintained / abandoned."),
    ("End-of-Support Date", "eos_date", 18, "FDA: date the supplier stops supporting this version (YYYY-MM-DD)."),
    ("EOS Status", None, 30, "Calculated from the date - do not type here."),
    ("EOS Source / Justification", "eos_source", 40, "Where the date came from, or why it cannot be obtained."),
    ("Description", "description", 40, "What the component does in the device."),
]

VULN_COLUMNS = [
    ("Component Ref ID", "component_ref", 22, "Must match a Ref ID on the Components sheet."),
    ("Component", None, 28, "Filled in by the tool for readability."),
    ("Vulnerability ID", "id", 20, "e.g. CVE-2021-44228"),
    ("Source", "source", 10, "NVD, OSV, Manual, supplier advisory ..."),
    ("Severity", "severity", 10, "critical / high / medium / low"),
    ("CVSS Score", "cvss_score", 10, "Base score 0.0 - 10.0"),
    ("CVSS Vector", "cvss_vector", 40, ""),
    ("CWE", "cwe", 12, ""),
    ("In CISA KEV", "kev", 11, "Yes = known to be exploited in the wild."),
    ("KEV Date Added", "kev_date_added", 14, ""),
    ("KEV Due Date", "kev_due_date", 14, "Deadline CISA set for US federal agencies."),
    ("KEV Ransomware Use", "kev_ransomware", 14, ""),
    ("EPSS", "epss", 8, "Probability (0-1) of exploitation in the next 30 days."),
    ("Published", "published", 12, ""),
    ("Description", "description", 50, ""),
    ("Analysis Status", "status", 18, "VEX state: in_triage, exploitable, not_affected, resolved ..."),
    ("Justification", "justification", 26, "Why 'not_affected' (VEX justification)."),
    ("Safety & Security Risk Assessment", "risk_assessment", 50,
     "Can it be exploited in THIS device? What is the patient-safety impact?"),
    ("Risk Controls / Remediation", "risk_controls", 50, "Patch plan, compensating controls, user guidance."),
    ("Notes", "notes", 30, ""),
]

INFO_FIELDS = [
    ("Device / Product Name", "device_name", "The medical device (or software product) this SBOM describes."),
    ("Device Software Version", "device_version", "Version of the device software/firmware the SBOM was made for."),
    ("Manufacturer", "manufacturer", "The device manufacturer (the 'supplier' of the top-level product)."),
    ("SBOM Author", "author", "Who created this SBOM data. Minimum element."),
    ("SBOM Timestamp", "timestamp", "When the SBOM data was assembled (ISO 8601, UTC). Minimum element."),
    ("SBOM Serial / Namespace", "serial", "Unique ID of this SBOM document. Leave blank to generate one."),
    ("SBOM Version", "sbom_version", "Increase by 1 each time the SBOM for the same build is revised."),
    ("Generation Context", "lifecycle", "Lifecycle phase the SBOM was made in: " + ", ".join(LIFECYCLE_PHASES) + "."),
    ("Device Direct Dependencies", "device_depends_on",
     "Ref IDs the device uses directly, separated by ';'. Blank = every component nothing else depends on."),
    ("SBOM Tool", "tool", "Tool(s) that produced the original SBOM (information only)."),
    ("Original Format", "source_format", "Format this workbook was converted from (information only)."),
]

HEADER_FILL = PatternFill("solid", start_color="1F3864")
HEADER_FONT = Font(bold=True, color="FFFFFF")
CALC_FILL = PatternFill("solid", start_color="E7E6E6")
RED = PatternFill("solid", start_color="F8CBAD", end_color="F8CBAD")
AMBER = PatternFill("solid", start_color="FFE699", end_color="FFE699")
GREEN = PatternFill("solid", start_color="C6E0B4", end_color="C6E0B4")
WRAP = Alignment(wrap_text=True, vertical="top")

START_TEXT = [
    ("How this workbook works", [
        "1. 'SBOM Info' holds facts about the SBOM and the device.",
        "2. 'Components' has one row per software component. Grey columns are calculated - do not type in them.",
        "3. 'Vulnerabilities' is the software composition analysis (SCA): one row per CVE per component.",
        "   Add CVEs by hand, or let 'sbomtool sca' look them up and flag CISA KEV entries.",
        "4. Save, then run:  sbomtool to-sbom <this file> -o my-sbom.cdx.json   to get a machine-readable SBOM.",
        "5. 'SCA Summary' and 'FDA Gap Check' are regenerated every time you run 'sbomtool sca'; edits there are not read back.",
    ]),
    ("What FDA looks for in an SBOM (study summary)", [
        "- A machine-readable SBOM covering commercial, open-source and off-the-shelf components (FD&C Act section 524B(b)(3)).",
        "- The SBOM minimum elements: supplier, component name, version, unique identifier, dependency relationship, SBOM author, timestamp.",
        "- For each component: the software LEVEL OF SUPPORT and the END-OF-SUPPORT DATE (or a justification if unobtainable).",
        "- All known vulnerabilities in those components (check the CISA KEV catalog), each with a safety and security risk assessment and the risk controls applied.",
        "See docs/FDA-EXPECTATIONS.md in the repository for sources and detail.",
    ]),
]


def _style_header(ws, columns) -> None:
    for idx, (header, attr, width, _help) in enumerate(columns, start=1):
        cell = ws.cell(row=1, column=idx, value=header)
        cell.fill, cell.font = HEADER_FILL, HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center")
        ws.column_dimensions[get_column_letter(idx)].width = width
    ws.row_dimensions[1].height = 32
    ws.freeze_panes = "C2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(columns))}1"


def _list_validation(ws, values, col_letter, last_row, strict=False):
    dv = DataValidation(type="list", formula1='"' + ",".join(values) + '"', allow_blank=True)
    dv.showErrorMessage = strict
    ws.add_data_validation(dv)
    dv.add(f"{col_letter}2:{col_letter}{last_row}")


def _col(columns, header) -> str:
    return get_column_letter([c[0] for c in columns].index(header) + 1)


def _write_start(wb) -> None:
    ws = wb.active
    ws.title = SHEET_START
    ws.column_dimensions["A"].width = 130
    ws["A1"] = "SBOM Learning Workbook"
    ws["A1"].font = Font(bold=True, size=16)
    ws["A2"] = DISCLAIMER
    ws["A2"].font = Font(bold=True, color="C00000")
    ws["A2"].alignment = WRAP
    ws.row_dimensions[2].height = 34
    ws["A3"] = f"Generated by sbomtool {__version__}"
    row = 5
    for title, lines in START_TEXT:
        ws.cell(row=row, column=1, value=title).font = Font(bold=True, size=12)
        row += 1
        for line in lines:
            ws.cell(row=row, column=1, value=line).alignment = WRAP
            row += 1
        row += 1
    ws.cell(row=row, column=1, value="Column guide").font = Font(bold=True, size=12)
    row += 1
    for sheet, cols in ((SHEET_COMP, COMPONENT_COLUMNS), (SHEET_VULN, VULN_COLUMNS)):
        for header, _attr, _w, help_text in cols:
            if help_text:
                ws.cell(row=row, column=1, value=f"{sheet} > {header}: {help_text}").alignment = WRAP
                row += 1


def _write_info(wb, sbom: Sbom) -> None:
    ws = wb.create_sheet(SHEET_INFO)
    for idx, (header, width) in enumerate((("Field", 30), ("Value", 50), ("What it means", 90)), 1):
        cell = ws.cell(row=1, column=idx, value=header)
        cell.fill, cell.font = HEADER_FILL, HEADER_FONT
        ws.column_dimensions[get_column_letter(idx)].width = width
    for row, (label, attr, help_text) in enumerate(INFO_FIELDS, start=2):
        value = getattr(sbom, attr)
        if isinstance(value, list):
            value = "; ".join(value)
        ws.cell(row=row, column=1, value=label).font = Font(bold=True)
        ws.cell(row=row, column=2, value=value if value != "" else None)
        ws.cell(row=row, column=3, value=help_text).alignment = WRAP
        if attr == "lifecycle":
            dv = DataValidation(type="list", formula1='"' + ",".join(LIFECYCLE_PHASES) + '"',
                                allow_blank=True, showErrorMessage=False)
            ws.add_data_validation(dv)
            dv.add(f"B{row}")


def _write_components(wb, sbom: Sbom) -> None:
    ws = wb.create_sheet(SHEET_COMP)
    _style_header(ws, COMPONENT_COLUMNS)
    last = len(sbom.components) + 1 + EXTRA_ROWS
    name_col, eos_col = _col(COMPONENT_COLUMNS, "Component Name"), _col(COMPONENT_COLUMNS, "End-of-Support Date")
    lvl_col, status_col = _col(COMPONENT_COLUMNS, "Level of Support"), _col(COMPONENT_COLUMNS, "EOS Status")

    for row in range(2, last + 1):
        comp = sbom.components[row - 2] if row - 2 < len(sbom.components) else None
        for idx, (header, attr, _w, _h) in enumerate(COMPONENT_COLUMNS, start=1):
            cell = ws.cell(row=row, column=idx)
            if header == "EOS Status":
                e, n, l = f"{eos_col}{row}", f"{name_col}{row}", f"{lvl_col}{row}"
                cell.value = (
                    f'=IF({n}="","",IF({e}="",IF(OR({l}="No longer maintained",{l}="Abandoned"),'
                    f'"{EOS_UNSUPPORTED}","{EOS_UNKNOWN}"),IF(ISNUMBER({e}),IF({e}<TODAY(),"{EOS_PAST}",'
                    f'IF({e}<=TODAY()+365,"{EOS_SOON}","{EOS_OK}")),"{EOS_BAD_DATE}")))'
                )
                cell.fill = CALC_FILL
                continue
            if header == "End-of-Support Date":
                cell.number_format = "yyyy-mm-dd"
            if comp is None:
                continue
            value = getattr(comp, attr)
            if attr == "depends_on":
                value = "; ".join(value)
            elif attr == "eos_date":
                value = parse_date(value) or value
            cell.value = value if value != "" else None

    _list_validation(ws, COMPONENT_TYPES, _col(COMPONENT_COLUMNS, "Type"), last)
    _list_validation(ws, ORIGINS, _col(COMPONENT_COLUMNS, "Origin"), last)
    _list_validation(ws, SUPPORT_LEVELS, lvl_col, last)
    rng = f"{status_col}2:{status_col}{last}"
    for text, fill in ((EOS_PAST, RED), (EOS_UNSUPPORTED, RED), (EOS_BAD_DATE, RED),
                       (EOS_SOON, AMBER), (EOS_UNKNOWN, AMBER), (EOS_OK, GREEN)):
        ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=[f'"{text}"'], fill=fill))


def _write_vulns(wb, sbom: Sbom) -> None:
    ws = wb.create_sheet(SHEET_VULN)
    _style_header(ws, VULN_COLUMNS)
    last = len(sbom.vulnerabilities) + 1 + EXTRA_ROWS
    for row, v in enumerate(sbom.vulnerabilities, start=2):
        comp = sbom.component(v.component_ref)
        for idx, (header, attr, _w, _h) in enumerate(VULN_COLUMNS, start=1):
            cell = ws.cell(row=row, column=idx)
            if header == "Component":
                cell.value = f"{comp.name} {comp.version}".strip() if comp else None
                cell.fill = CALC_FILL
                continue
            value = getattr(v, attr)
            if attr == "kev":
                value = "Yes" if value else "No"
            cell.value = value if value != "" else None
            if attr in ("description", "risk_assessment", "risk_controls"):
                cell.alignment = WRAP
    _list_validation(ws, ["Yes", "No"], _col(VULN_COLUMNS, "In CISA KEV"), last)
    _list_validation(ws, VEX_STATES, _col(VULN_COLUMNS, "Analysis Status"), last)
    _list_validation(ws, VEX_JUSTIFICATIONS, _col(VULN_COLUMNS, "Justification"), last)
    _list_validation(ws, ["critical", "high", "medium", "low", "none"], _col(VULN_COLUMNS, "Severity"), last)
    kev, sev = _col(VULN_COLUMNS, "In CISA KEV"), _col(VULN_COLUMNS, "Severity")
    ws.conditional_formatting.add(f"{kev}2:{kev}{last}", CellIsRule(operator="equal", formula=['"Yes"'], fill=RED))
    ws.conditional_formatting.add(f"{sev}2:{sev}{last}", FormulaRule(
        formula=[f'OR(LOWER({sev}2)="critical",LOWER({sev}2)="high")'], fill=RED))
    ws.conditional_formatting.add(f"{sev}2:{sev}{last}", FormulaRule(
        formula=[f'LOWER({sev}2)="medium"'], fill=AMBER))


def _write_summary(wb, summary: Dict[str, Any]) -> None:
    ws = wb.create_sheet(SHEET_SUMMARY)
    ws["A1"] = "Software Composition Analysis - Summary"
    ws["A1"].font = Font(bold=True, size=14)
    ws["A2"] = (f"Snapshot calculated on {summary['as_of']}. Re-run 'sbomtool sca' after editing; "
                "this sheet does not update itself.")
    ws["A3"] = DISCLAIMER
    ws["A3"].font = Font(bold=True, color="C00000")
    facts = [
        ("Components", summary["components"]),
        ("Vulnerabilities listed", summary["vulnerabilities"]),
        ("In CISA KEV (known exploited)", summary["kev"]),
        ("Not yet triaged", summary["untriaged"]),
    ]
    for status in (EOS_PAST, EOS_UNSUPPORTED, EOS_SOON, EOS_OK, EOS_UNKNOWN, EOS_BAD_DATE):
        if summary["eos_counts"].get(status) or status in (EOS_PAST, EOS_SOON, EOS_UNKNOWN):
            facts.append((f"Components: {status}", summary["eos_counts"].get(status, 0)))
    for sev in ("critical", "high", "medium", "low", "unknown"):
        if summary["severity_counts"].get(sev):
            facts.append((f"Vulnerabilities: {sev}", summary["severity_counts"][sev]))
    row = 5
    for label, value in facts:
        ws.cell(row=row, column=1, value=label).font = Font(bold=True)
        ws.cell(row=row, column=2, value=value)
        row += 1
    row += 1
    headers = [("Ref ID", 30), ("Component", 26), ("Version", 14), ("Supplier", 24),
               ("Level of Support", 20), ("End-of-Support Date", 18), ("EOS Status", 30),
               ("Days to EOS", 12), ("Vulnerabilities", 14), ("Open / Untriaged", 14),
               ("In KEV", 8), ("Highest Severity", 14)]
    for idx, (header, width) in enumerate(headers, start=1):
        cell = ws.cell(row=row, column=idx, value=header)
        cell.fill, cell.font = HEADER_FILL, HEADER_FONT
        ws.column_dimensions[get_column_letter(idx)].width = max(
            width, ws.column_dimensions[get_column_letter(idx)].width or 0)
    ws.column_dimensions["A"].width = 34
    fills = {EOS_PAST: RED, EOS_UNSUPPORTED: RED, EOS_BAD_DATE: RED, EOS_SOON: AMBER,
             EOS_UNKNOWN: AMBER, EOS_OK: GREEN}
    for r in summary["rows"]:
        row += 1
        values = [r["ref"], r["name"], r["version"], r["supplier"], r["support_level"],
                  r["eos_date"], r["eos_status"], r["days_to_eos"], r["vulns"], r["open"],
                  r["kev"], r["worst"]]
        for idx, value in enumerate(values, start=1):
            ws.cell(row=row, column=idx, value=value if value != "" else None)
        ws.cell(row=row, column=7).fill = fills.get(r["eos_status"], AMBER)
        if r["kev"]:
            ws.cell(row=row, column=11).fill = RED
        if r["worst"] in ("critical", "high"):
            ws.cell(row=row, column=12).fill = RED


def _write_gaps(wb, findings) -> None:
    ws = wb.create_sheet(SHEET_GAP)
    ws["A1"] = ("Study aid only: a clean result does NOT mean the SBOM is acceptable to FDA. "
                + DISCLAIMER)
    ws["A1"].font = Font(bold=True, color="C00000")
    for idx, (header, width) in enumerate((("Priority", 10), ("Item", 34), ("Finding", 100),
                                           ("Where the expectation comes from", 60)), 1):
        cell = ws.cell(row=2, column=idx, value=header)
        cell.fill, cell.font = HEADER_FILL, HEADER_FONT
        ws.column_dimensions[get_column_letter(idx)].width = width
    fills = {"High": RED, "Medium": AMBER}
    for row, f in enumerate(findings, start=3):
        ws.cell(row=row, column=1, value=f.severity).fill = fills.get(f.severity, PatternFill())
        ws.cell(row=row, column=2, value=f.item)
        ws.cell(row=row, column=3, value=f.message).alignment = WRAP
        ws.cell(row=row, column=4, value=f.reference)
    if not findings:
        ws["A3"] = "No gaps found by this simple check."
    ws.freeze_panes = "A3"


def write_workbook(sbom: Sbom, path: str, summary: Optional[Dict[str, Any]] = None,
                   findings: Optional[list] = None) -> None:
    ensure_unique_refs(sbom.components)
    wb = Workbook()
    _write_start(wb)
    _write_info(wb, sbom)
    _write_components(wb, sbom)
    _write_vulns(wb, sbom)
    if summary is not None:
        _write_summary(wb, summary)
    if findings is not None:
        _write_gaps(wb, findings)
    _neutralise_formulas(wb)
    wb.save(path)


def _neutralise_formulas(wb) -> None:
    """Stop text from an SBOM being run as a spreadsheet formula.

    A component name such as "=HYPERLINK(...)" would otherwise become a live
    formula when the workbook is opened. Only this tool's own EOS Status
    formulas are left as formulas; every other cell is stored as plain text.
    """
    status_col = [c[0] for c in COMPONENT_COLUMNS].index("EOS Status") + 1
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if cell.data_type != "f":
                    continue
                if ws.title == SHEET_COMP and cell.column == status_col and cell.row > 1:
                    continue
                cell.data_type = "s"


# --------------------------------------------------------------------------
# Reading
# --------------------------------------------------------------------------

def _norm(text: Any) -> str:
    return "".join(ch for ch in str(text or "").lower() if ch.isalnum())


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, date):
        return iso_date(value)
    return str(value).strip()


def _split(value: Any) -> List[str]:
    return [p.strip() for p in _text(value).replace(",", ";").replace("\n", ";").split(";") if p.strip()]


def _number(value: Any) -> Optional[float]:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _rows(ws, columns):
    """Yield {attr: cell value} per data row, matching columns by header text."""
    header_to_attr = {_norm(h): attr for h, attr, _w, _hlp in columns if attr}
    rows = ws.iter_rows(values_only=True)
    try:
        header = next(rows)
    except StopIteration:
        return
    mapping = {i: header_to_attr[_norm(h)] for i, h in enumerate(header) if _norm(h) in header_to_attr}
    for values in rows:
        row = {attr: values[i] for i, attr in mapping.items() if i < len(values)}
        if any(v not in (None, "") for v in row.values()):
            yield row


def _find_sheet(wb, name):
    for title in wb.sheetnames:
        if _norm(title) == _norm(name):
            return wb[title]
    return None


def read_workbook(path: str) -> Sbom:
    # Formulas are only in calculated columns, which are ignored, so the file
    # does not need to have been recalculated by Excel.
    wb = load_workbook(path, data_only=False)
    comp_ws = _find_sheet(wb, SHEET_COMP)
    if comp_ws is None:
        raise ValueError(
            f"{path}: no '{SHEET_COMP}' sheet found. Start from 'sbomtool template' so the "
            "sheet and column names match.")
    sbom = Sbom()

    info_ws = _find_sheet(wb, SHEET_INFO)
    if info_ws is not None:
        labels = {_norm(label): attr for label, attr, _h in INFO_FIELDS}
        for row in info_ws.iter_rows(min_row=2, max_col=2, values_only=True):
            attr = labels.get(_norm(row[0]))
            if not attr or row[1] in (None, ""):
                continue
            if attr == "device_depends_on":
                sbom.device_depends_on = _split(row[1])
            elif attr == "sbom_version":
                sbom.sbom_version = int(_number(row[1]) or 1)
            elif attr == "timestamp" and hasattr(row[1], "strftime"):
                sbom.timestamp = row[1].strftime("%Y-%m-%dT%H:%M:%SZ")
            else:
                setattr(sbom, attr, _text(row[1]))

    for row in _rows(comp_ws, COMPONENT_COLUMNS):
        if not _text(row.get("name")) and not _text(row.get("ref")):
            continue
        comp = Component(ref=_text(row.get("ref")), name=_text(row.get("name")))
        for attr in ("version", "supplier", "origin", "purl", "cpe", "hash_alg", "hash_value",
                     "license", "description", "support_level", "eos_source"):
            setattr(comp, attr, _text(row.get(attr)))
        comp.type = _text(row.get("type")) or "library"
        comp.depends_on = _split(row.get("depends_on"))
        comp.eos_date = iso_date(row.get("eos_date"))
        sbom.components.append(comp)
    ensure_unique_refs(sbom.components)

    vuln_ws = _find_sheet(wb, SHEET_VULN)
    if vuln_ws is not None:
        for row in _rows(vuln_ws, VULN_COLUMNS):
            vid = _text(row.get("id"))
            if not vid:
                continue
            v = Vulnerability(component_ref=_text(row.get("component_ref")), id=vid)
            for attr in ("source", "description", "cvss_vector", "severity", "cwe",
                         "kev_ransomware", "status", "justification", "risk_assessment",
                         "risk_controls", "notes"):
                setattr(v, attr, _text(row.get(attr)))
            for attr in ("kev_date_added", "kev_due_date", "published"):
                setattr(v, attr, iso_date(row.get(attr)))
            v.kev = _text(row.get("kev")).lower() in ("yes", "y", "true", "1")
            v.cvss_score = _number(row.get("cvss_score"))
            v.epss = _number(row.get("epss"))
            v.status = v.status.lower().replace(" ", "_")
            sbom.vulnerabilities.append(v)
    return sbom
