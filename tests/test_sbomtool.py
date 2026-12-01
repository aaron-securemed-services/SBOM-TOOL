import json
from datetime import date
from pathlib import Path

import pytest
from openpyxl import load_workbook

from sbomtool import sca
from sbomtool.cli import load, main
from sbomtool.cyclonedx import from_cyclonedx, to_cyclonedx
from sbomtool.excel import read_workbook, write_workbook
from sbomtool.model import Component, Sbom, Vulnerability
from sbomtool.spdx import from_spdx, to_spdx
from sbomtool.validate import gap_check

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "infusion-pump.cdx.json"
SCHEMAS = Path(__file__).resolve().parent / "schemas"
LOG4SHELL = "CVE-2021-44228"
KEV = {LOG4SHELL: {"cveID": LOG4SHELL, "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
                   "knownRansomwareCampaignUse": "Known",
                   "shortDescription": "Apache Log4j2 JNDI remote code execution.",
                   "cwes": ["CWE-502"]}}


@pytest.fixture
def sbom():
    s = load(str(EXAMPLE))
    s.vulnerabilities.append(Vulnerability(
        component_ref="log4j-core", id=LOG4SHELL, source="Manual", cvss_score=10.0,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", severity="critical",
        cwe="CWE-502", status="exploitable", risk_assessment="Reachable from service port.",
        risk_controls="Upgrade to 2.17.1", published="2021-12-10", epss=0.94))
    return s


def as_dict(s):
    comps = sorted((vars(c).copy() for c in s.components), key=lambda c: c["ref"])
    vulns = sorted((vars(v).copy() for v in s.vulnerabilities), key=lambda v: (v["component_ref"], v["id"]))
    return comps, vulns, sorted(s.top_level_refs())


def test_reads_example(sbom):
    assert sbom.device_name.startswith("PulseFlow")
    assert sbom.manufacturer == "Example Medical Inc."
    assert sbom.lifecycle == "build"
    assert len(sbom.components) == 8
    ssl = sbom.component("openssl")
    assert (ssl.eos_date, ssl.support_level, ssl.origin) == ("2023-09-11", "No longer maintained", "Open source")
    assert ssl.depends_on == ["zlib"]
    assert sbom.device_depends_on == ["pump-control-app", "linux-kernel", "busybox", "vitalrtos"]
    assert sbom.component("sqlite").license == "Public Domain"


def test_excel_round_trip(sbom, tmp_path):
    path = tmp_path / "a.xlsx"
    write_workbook(sbom, str(path))
    back = read_workbook(str(path))
    assert as_dict(back) == as_dict(sbom)
    for attr in ("device_name", "device_version", "manufacturer", "author", "timestamp",
                 "serial", "lifecycle", "sbom_version"):
        assert getattr(back, attr) == getattr(sbom, attr), attr


def test_cyclonedx_round_trip(sbom):
    back = from_cyclonedx(to_cyclonedx(sbom))
    assert as_dict(back) == as_dict(sbom)


def test_excel_to_cyclonedx_to_excel(sbom, tmp_path):
    """The headline workflow: Excel -> machine readable -> Excel loses nothing."""
    x1, j, x2 = tmp_path / "1.xlsx", tmp_path / "1.cdx.json", tmp_path / "2.xlsx"
    write_workbook(sbom, str(x1))
    assert main(["to-sbom", str(x1), "-o", str(j)]) == 0
    assert main(["to-excel", str(j), "-o", str(x2)]) == 0
    assert as_dict(read_workbook(str(x2))) == as_dict(sbom)


def test_spdx_round_trip(sbom):
    back = from_spdx(to_spdx(sbom))
    a, b = as_dict(back), as_dict(sbom)
    assert a[0] == b[0]          # components incl. EOS date, support level, deps
    assert a[2] == b[2]
    assert [(v.component_ref, v.id) for v in back.vulnerabilities] == [("log4j-core", LOG4SHELL)]
    assert back.device_name == sbom.device_name and back.manufacturer == sbom.manufacturer


def _validator(schema_file):
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    resources = []
    for p in SCHEMAS.glob("*.json"):
        doc = json.loads(p.read_text())
        resource = referencing.Resource.from_contents(doc, default_specification=referencing.jsonschema.DRAFT7)
        resources.append((doc.get("$id", p.name), resource))
        resources.append((p.name, resource))
    registry = referencing.Registry().with_resources(resources)
    schema = json.loads((SCHEMAS / schema_file).read_text())
    return jsonschema.Draft7Validator(schema, registry=registry,
                                      format_checker=jsonschema.FormatChecker())


def test_output_validates_against_official_schemas(sbom):
    import referencing.jsonschema  # noqa: F401
    errors = list(_validator("bom-1.6.schema.json").iter_errors(to_cyclonedx(sbom)))
    assert not errors, errors[:3]
    errors = list(_validator("spdx-2.3.schema.json").iter_errors(to_spdx(sbom)))
    assert not errors, errors[:3]


def test_messy_hand_typed_workbook_still_gives_valid_cyclonedx(tmp_path):
    import referencing.jsonschema  # noqa: F401
    s = Sbom(device_name="Dev", components=[
        Component(ref="", name="lib a", version="1", hash_alg="sha256", hash_value="nothex",
                  license="Custom EULA v2", type="widget", depends_on=["ghost"]),
        Component(ref="", name="lib a", version="1", license="MIT OR Apache-2.0"),
    ], vulnerabilities=[Vulnerability(component_ref="nope", id="CVE-2020-0001",
                                      status="whatever", severity="Scary", cwe="CWE-79; CWE-89")])
    path = tmp_path / "m.xlsx"
    write_workbook(s, str(path))
    doc = to_cyclonedx(read_workbook(str(path)))
    assert not list(_validator("bom-1.6.schema.json").iter_errors(doc))
    assert len({c["bom-ref"] for c in doc["components"]}) == 2
    assert doc["components"][1]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    assert doc["vulnerabilities"][0]["cwes"] == [79, 89]
    assert not list(_validator("spdx-2.3.schema.json").iter_errors(to_spdx(read_workbook(str(path)))))


def test_excel_dates_typed_as_real_dates_or_us_text(sbom, tmp_path):
    path = tmp_path / "d.xlsx"
    write_workbook(sbom, str(path))
    wb = load_workbook(path)
    ws = wb["Components"]
    headers = [c.value for c in ws[1]]
    col = headers.index("End-of-Support Date") + 1
    assert ws.cell(row=3, column=col).value.date() == date(2024, 12, 5)  # stored as a real date
    ws.cell(row=3, column=col).value = "12/05/2025"
    assert ws.cell(row=3, column=headers.index("EOS Status") + 1).value.startswith("=IF(")
    wb.save(path)
    assert read_workbook(str(path)).component("linux-kernel").eos_date == "2025-12-05"


def test_eos_status():
    today = date(2026, 12, 1)
    f = lambda **kw: sca.eos_status(Component(ref="x", name="x", **kw), today)
    assert f(eos_date="2023-09-11") == (sca.EOS_PAST, -1177)
    assert f(eos_date="2027-06-30") == (sca.EOS_SOON, 211)
    assert f(eos_date="2033-12-31")[0] == sca.EOS_OK
    assert f() == (sca.EOS_UNKNOWN, None)
    assert f(support_level="Abandoned") == (sca.EOS_UNSUPPORTED, None)
    assert f(eos_date="next year") == (sca.EOS_BAD_DATE, None)


def test_cvss_scores():
    assert sca.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert sca.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert sca.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") == 7.5
    assert sca.cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 7.8
    assert sca.cvss3_base_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N") == 4.7
    assert sca.cvss3_base_score("garbage") is None


def test_kev_and_manual_cves(sbom):
    assert sca.add_manual_cves(sbom, ["openssl=cve-2022-0778", "log4j-core=" + LOG4SHELL]) == 1
    assert sca.apply_kev(sbom, KEV) == 1
    v = next(v for v in sbom.vulnerabilities if v.id == LOG4SHELL)
    assert v.kev and v.kev_due_date == "2021-12-24" and v.kev_ransomware == "Known"
    assert v.risk_assessment == "Reachable from service port."   # manual work untouched
    other = next(v for v in sbom.vulnerabilities if v.id == "CVE-2022-0778")
    assert not other.kev and other.status == "in_triage"
    with pytest.raises(ValueError):
        sca.add_manual_cves(sbom, ["missing=CVE-2022-0778"])
    with pytest.raises(ValueError):
        sca.add_manual_cves(sbom, ["openssl=not-a-cve"])


def test_kev_from_real_format_file(sbom, tmp_path):
    p = tmp_path / "kev.json"
    p.write_text(json.dumps({"catalogVersion": "x", "vulnerabilities": list(KEV.values())}))
    assert sca.apply_kev(sbom, sca.load_kev(str(p))) == 1


def test_online_lookups_with_canned_responses(sbom):
    sbom.vulnerabilities.clear()
    sbom.component("openssl").eos_date = ""
    sbom.component("openssl").support_level = ""
    calls = []

    def fetch(url, data=None, headers=None, timeout=30):
        calls.append(url)
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-jfh8-c2jp-5v3q"}]}
                                if "log4j" in q["package"]["purl"] else {} for q in data["queries"]]}
        if "/vulns/" in url:
            return {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": [LOG4SHELL], "summary": "RCE in Log4j",
                    "published": "2021-12-10T00:40:56Z",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                    "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-502"]}}
        if "first.org" in url:
            return {"data": [{"cve": LOG4SHELL, "epss": "0.94358", "percentile": "0.99"}]}
        if "endoflife.date" in url and url.endswith("/openssl.json"):
            return [{"cycle": "3.0", "eol": "2026-09-07"}, {"cycle": "1.1.1", "eol": "2023-09-11"},
                    {"cycle": "1.1.0", "eol": "2019-09-11"}]
        if "endoflife.date" in url:
            return [{"cycle": "9", "eol": False}]
        if "nvd.nist.gov" in url and "cpeName" in url and "zlib" in url:
            return {"vulnerabilities": [{"cve": {
                "id": "CVE-2018-25032", "published": "2022-03-25T09:15:08.187",
                "descriptions": [{"lang": "en", "value": "zlib memory corruption when deflating."}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                    "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}]},
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}]}}]}
        return {"vulnerabilities": []}

    quiet = lambda *a: None
    assert sca.enrich_osv(sbom, fetch, quiet) == 1
    v = sbom.vulnerabilities[0]
    assert (v.id, v.component_ref, v.cvss_score, v.severity, v.cwe, v.published, v.status) == (
        LOG4SHELL, "log4j-core", 10.0, "critical", "CWE-502", "2021-12-10", "in_triage")
    assert sca.enrich_osv(sbom, fetch, quiet) == 0        # running twice does not duplicate
    assert sca.enrich_epss(sbom, fetch, quiet) == 1 and v.epss == 0.94358
    assert sca.enrich_nvd(sbom, fetch, quiet, sleep=lambda s: None) == 1
    z = sbom.vulnerabilities[-1]
    assert (z.id, z.component_ref, z.cvss_score, z.severity, z.cwe) == (
        "CVE-2018-25032", "zlib", 7.5, "high", "CWE-787")
    assert sca.enrich_eos(sbom, fetch, quiet) == 1
    ssl = sbom.component("openssl")
    assert ssl.eos_date == "2023-09-11" and ssl.support_level == "No longer maintained"
    assert sbom.component("linux-kernel").eos_date == "2024-12-05"   # typed values never overwritten
    # privacy: nothing identifying the device or manufacturer leaves the machine
    assert not any("PulseFlow" in c or "Example" in c for c in calls)


def test_gap_check(sbom):
    sca.apply_kev(sbom, KEV)
    sbom.vulnerabilities[0].risk_assessment = ""
    sbom.vulnerabilities[0].risk_controls = ""
    findings = gap_check(sbom, today=date(2026, 12, 1))
    text = "\n".join(f"{f.severity}|{f.item}|{f.message}" for f in findings)
    assert "High|openssl 1.1.1k|Past end of support since 2023-09-11" in text
    assert "Medium|VitalRTOS (fictional) 7.2|End of support in 211 days" in text
    assert "High|zlib 1.2.11|No software level of support" in text
    assert "High|zlib 1.2.11|No end-of-support date." in text
    assert "Medium|log4j-core 2.14.1|No end-of-support date (a source" in text
    assert "Known Exploited Vulnerabilities catalog and has no" in text
    assert "exploitable but no risk controls" in text
    assert "Medium|VitalRTOS (fictional) 7.2|No machine-processable identifier" in text
    assert findings[0].severity == "High"
    empty = gap_check(Sbom())
    assert any("no components" in f.message for f in empty)


def test_sca_command_writes_separate_workbook(tmp_path):
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": list(KEV.values())}))
    out = tmp_path / "sca.xlsx"
    assert main(["sca", str(EXAMPLE), "-o", str(out), "--kev-file", str(kev),
                 "--add-cve", "log4j-core=" + LOG4SHELL, "--add-cve", "openssl=CVE-2022-0778"]) == 0
    wb = load_workbook(out)
    assert wb.sheetnames == ["Start Here", "SBOM Info", "Components", "Vulnerabilities",
                             "SCA Summary", "FDA Gap Check"]
    cells = [c for row in wb["SCA Summary"].iter_rows(values_only=True) for c in row if c]
    assert "In CISA KEV (known exploited)" in cells and sca.EOS_PAST in cells
    back = read_workbook(str(out))                 # the SCA workbook is itself convertible
    assert [(v.id, v.kev) for v in back.vulnerabilities] == [(LOG4SHELL, True), ("CVE-2022-0778", False)]
    doc = to_cyclonedx(back)
    assert {p["name"]: p["value"] for p in doc["vulnerabilities"][0]["properties"]}["sbomtool:kev"] == "true"


def test_reads_other_tools_output_shapes():
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.4",
           "metadata": {"tools": [{"vendor": "x", "name": "syft", "version": "1"}],
                        "component": {"bom-ref": "root", "name": "app", "version": "1",
                                      "supplier": {"name": "Maker"}}},
           "components": [{"type": "library", "name": "a", "version": "1", "publisher": "Pub",
                           "bom-ref": "pkg:npm/a@1",
                           "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
                           "licenses": [{"license": {"id": "MIT"}}],
                           "components": [{"type": "library", "name": "inner", "bom-ref": "in"}]},
                          {"type": "library", "name": "noref"}],
           "vulnerabilities": [{"id": "CVE-2020-1", "ratings": [
               {"method": "other", "score": 1}, {"method": "CVSSv31", "score": 8.1, "severity": "high"}],
               "affects": [{"ref": "pkg:npm/a@1"}, {"ref": "in"}]}]}
    s = from_cyclonedx(cdx)
    assert s.tool == "syft 1" and s.manufacturer == "Maker"
    assert [c.name for c in s.components] == ["a", "inner", "noref"]
    assert s.components[0].supplier == "Pub" and s.components[0].depends_on == ["in"]
    assert s.components[2].ref == "noref"
    assert [(v.component_ref, v.cvss_score) for v in s.vulnerabilities] == [("pkg:npm/a@1", 8.1), ("in", 8.1)]

    spdx = {"spdxVersion": "SPDX-2.2", "name": "doc", "documentDescribes": ["SPDXRef-root"],
            "creationInfo": {"created": "2026-01-01T00:00:00Z",
                             "creators": ["Tool: syft-1", "Organization: Maker"]},
            "packages": [{"SPDXID": "SPDXRef-root", "name": "fw", "versionInfo": "2"},
                         {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1",
                          "supplier": "Organization: Sup", "licenseDeclared": "NOASSERTION",
                          "licenseConcluded": "MIT", "validUntilDate": "2027-01-01T00:00:00Z",
                          "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                            "referenceLocator": "cpe:2.3:a:a:a:1:*:*:*:*:*:*:*"}]},
                         {"SPDXID": "SPDXRef-b", "name": "b"}],
            "relationships": [{"spdxElementId": "SPDXRef-root", "relationshipType": "CONTAINS",
                               "relatedSpdxElement": "SPDXRef-a"},
                              {"spdxElementId": "SPDXRef-b", "relationshipType": "DEPENDENCY_OF",
                               "relatedSpdxElement": "SPDXRef-a"}]}
    s = from_spdx(spdx)
    assert (s.device_name, s.device_version, s.author, s.tool) == ("fw", "2", "Maker", "syft-1")
    a = s.component("a")
    assert (a.supplier, a.license, a.eos_date, a.depends_on) == ("Sup", "MIT", "2027-01-01", ["b"])
    assert s.device_depends_on == ["a"]


def test_cli_errors(tmp_path, capsys):
    bad = tmp_path / "x.json"
    bad.write_text("<bom/>")
    assert main(["to-excel", str(bad)]) == 2
    assert "not valid JSON" in capsys.readouterr().err
    bad.write_text("{}")
    assert main(["to-excel", str(bad)]) == 2
    assert main(["to-excel", str(tmp_path / "missing.json")]) == 2
    assert main(["template", "-o", str(tmp_path / "t.xlsx"), "--example"]) == 0
    assert len(read_workbook(str(tmp_path / "t.xlsx")).components) == 2
    assert main(["check", str(EXAMPLE)]) == 1


def test_web_api(tmp_path):
    from sbomtool import webapi
    webapi._state["sbom"] = None
    assert json.loads(webapi.run_sca("{}"))["error"] == "Open an SBOM first"
    bad = json.loads(webapi.load_file("notes.json", b"<bom/>"))
    assert bad["error"].startswith("notes.json: not valid JSON")
    assert "error" in json.loads(webapi.load_file("x.xlsx", b"not a zip"))

    view = json.loads(webapi.load_file("C:\\fakepath\\infusion pump.cdx.json", EXAMPLE.read_bytes()))
    assert view["stem"] == "infusion-pump" and view["summary"]["components"] == 8
    assert view["components"][2]["eos_status"] == sca.EOS_PAST
    assert any(f["severity"] == "High" for f in view["findings"])

    logs = []
    fetch = lambda url, data=None, headers=None, timeout=30: {"vulnerabilities": list(KEV.values())}
    view = json.loads(webapi.run_sca(json.dumps(
        {"add_cves": ["log4j-core=" + LOG4SHELL], "kev": True}), fetch, logs.append))
    assert view["summary"]["kev"] == 1 and view["vulnerabilities"][0]["kev"] is True
    assert any("1 of 1 listed" in line for line in logs)
    view = json.loads(webapi.run_sca(json.dumps({"kev_data": json.dumps({"vulnerabilities": []})}),
                                     fetch, logs.append))
    assert view["summary"]["kev"] == 0
    assert "no component with Ref ID" in json.loads(
        webapi.run_sca(json.dumps({"add_cves": ["nope=CVE-2020-1234"]}), fetch, logs.append))["error"]

    def broken(*a, **k):
        raise OSError("api.osv.dev: offline, blocked")
    view = json.loads(webapi.run_sca(json.dumps({"osv": True, "epss": True, "eol": True}), broken, logs.append))
    assert "components" in view and any("offline, blocked" in line for line in logs)

    for kind in ("xlsx", "sca"):
        p = tmp_path / f"{kind}.xlsx"
        p.write_bytes(webapi.export(kind))
        assert len(read_workbook(str(p)).vulnerabilities) == 1
        assert ("SCA Summary" in load_workbook(p).sheetnames) == (kind == "sca")
    assert json.loads(webapi.export("cyclonedx"))["vulnerabilities"][0]["id"] == LOG4SHELL
    assert json.loads(webapi.export("spdx"))["spdxVersion"] == "SPDX-2.3"
    p = tmp_path / "t.xlsx"
    p.write_bytes(webapi.template(True))
    assert len(read_workbook(str(p)).components) == 2
    # a workbook downloaded from the page can be loaded back into it
    view = json.loads(webapi.load_file("again.xlsx", webapi.export("sca")))
    assert view["summary"]["vulnerabilities"] == 1 and view["info"]["format"].startswith("CycloneDX")


def test_web_page_is_up_to_date():
    import subprocess, sys
    result = subprocess.run([sys.executable, str(ROOT / "web" / "build.py"), "--check"],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_sbom_text_cannot_become_a_spreadsheet_formula(tmp_path):
    evil = '=HYPERLINK("http://example.invalid","click")'
    s = Sbom(device_name="=1+1", author=evil, components=[
        Component(ref="a", name=evil, version="=2+2", supplier="+cmd", description=evil)],
        vulnerabilities=[Vulnerability(component_ref="a", id="CVE-2020-0001", description=evil,
                                       risk_assessment=evil)])
    path = tmp_path / "f.xlsx"
    write_workbook(s, str(path), summary=sca.summarize(s), findings=gap_check(s))
    wb = load_workbook(path)
    formulas = [(ws.title, c.coordinate) for ws in wb for row in ws.iter_rows() for c in row
                if c.data_type == "f"]
    assert formulas and all(sheet == "Components" and coord.startswith("O") for sheet, coord in formulas)
    back = read_workbook(str(path))                      # and the text itself survives intact
    assert back.components[0].name == evil and back.device_name == "=1+1"
    assert back.vulnerabilities[0].risk_assessment == evil
