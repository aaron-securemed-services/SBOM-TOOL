"""Rebuild the example files in this folder from infusion-pump.cdx.json.

    python examples/build_examples.py            # downloads the CISA KEV catalog
    python examples/build_examples.py kev.json   # or use a catalog you downloaded

The device, manufacturer, risk assessments and the "VitalRTOS" component are
fictional. They show what a worked analysis looks like, not what is correct
for any real device.
"""

import json
import sys
from pathlib import Path

from sbomtool import sca
from sbomtool.cli import load
from sbomtool.cyclonedx import to_cyclonedx
from sbomtool.excel import write_workbook
from sbomtool.spdx import to_spdx
from sbomtool.validate import gap_check

here = Path(__file__).resolve().parent
sbom = load(str(here / "infusion-pump.cdx.json"))

# 1. Machine readable -> Excel
write_workbook(sbom, str(here / "infusion-pump.xlsx"))
(here / "infusion-pump.spdx.json").write_text(json.dumps(to_spdx(sbom), indent=2) + "\n")

# 2. Software composition analysis: add CVEs, flag KEV, record the analysis
sca.add_manual_cves(sbom, ["log4j-core=CVE-2021-44228", "openssl=CVE-2022-0778", "zlib=CVE-2018-25032"])
sca.apply_kev(sbom, sca.load_kev(sys.argv[1] if len(sys.argv) > 1 else None))
worked = {
    "CVE-2021-44228": dict(
        cvss_score=10.0, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        severity="critical", published="2021-12-10", status="exploitable",
        description="Log4Shell: JNDI lookups in logged strings allow remote code execution.",
        risk_assessment="FICTIONAL EXAMPLE. The maintenance console logs the username typed at "
        "the service port, so attacker-controlled text reaches Log4j. Code execution on the "
        "application processor could alter infusion parameters: potential for serious patient harm.",
        risk_controls="FICTIONAL EXAMPLE. Upgrade to log4j-core 2.17.1 in release 2.3.1; until "
        "then the service port is disabled by default and field-service bulletin FSB-012 applies."),
    "CVE-2022-0778": dict(
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        severity="high", published="2022-03-15",
        description="Infinite loop in BN_mod_sqrt() when parsing certificates with crafted "
        "elliptic-curve parameters (denial of service)."),
    "CVE-2018-25032": dict(
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        severity="high", published="2022-03-25", status="not_affected",
        justification="code_not_reachable",
        description="Memory corruption in zlib when compressing (deflate) crafted input.",
        risk_assessment="FICTIONAL EXAMPLE. The device only decompresses (inflate) signed update "
        "packages; the vulnerable deflate code path is never called."),
}
for v in sbom.vulnerabilities:
    for key, value in worked.get(v.id, {}).items():
        setattr(v, key, value)

write_workbook(sbom, str(here / "infusion-pump-sca.xlsx"),
               summary=sca.summarize(sbom), findings=gap_check(sbom))

# 3. Excel (with the analysis) -> machine readable, vulnerabilities included
(here / "infusion-pump-with-vex.cdx.json").write_text(json.dumps(to_cyclonedx(sbom), indent=2) + "\n")
print("Rebuilt example files in", here)
