# SBOM Learning Tool

A free teaching tool from [SecureMed Services](https://www.securemed.services) for students
of medical device cybersecurity. It lets you:

1. **Convert a machine-readable SBOM to Excel** (CycloneDX JSON or SPDX 2.x JSON → `.xlsx`).
2. **Convert Excel to a machine-readable SBOM** (`.xlsx` → CycloneDX 1.6 JSON or SPDX 2.3 JSON).
3. **Build a separate software composition analysis (SCA)**: attach CVEs to components, flag
   those in the CISA Known Exploited Vulnerabilities (KEV) catalog, track each component's
   **level of support and end-of-support (EOS) date**, and run a gap check against what FDA
   asks for in a premarket submission.

> [!WARNING]
> **For learning purposes only. This tool has not been validated for industry use.**
> It has not been through software validation of any kind (for example under 21 CFR Part 820 /
> ISO 13485 as a quality-system tool), its output has not been verified against any regulatory
> requirement, and its vulnerability and end-of-support look-ups can be incomplete or wrong.
> Do not use it to prepare a regulatory submission, to make patient-safety or product-security
> decisions, or as evidence of compliance. The example device, manufacturer and risk assessments
> in this repository are fictional.

## Make it your own

This is a free, public tool from [SecureMed Services](https://www.securemed.services),
released under the [MIT License](LICENSE). You are welcome to fork it and build your own
version, more specific to what you want to achieve: your own device examples, rules or
scoring, a report layout that fits your course or team, or your own branding.

1. Click **Fork** at the top of this page to copy the repository into your own GitHub
   account, or download it as a zip.
2. Make your changes in your copy. [Development](#development) shows how to install it for editing and run
   the tests; `python web/build.py` rebuilds the single-page browser version.
3. Keep the `LICENSE` file and its copyright notice in your version.

A version you change is your own: the learning-purposes-only warning above applies to it
as well, and SecureMed Services has not reviewed it.

## Use it in the browser (no install)

Open `docs/index.html` in Chrome, Edge, Firefox or Safari, either by double-clicking a
downloaded copy or from a web address once the repository owner has published it with
GitHub Pages (Settings → Pages → Deploy from a branch → `main`, folder `/docs`).

The page does everything the command line does: open a CycloneDX / SPDX JSON file or a
workbook, download it as Excel, CycloneDX or SPDX, add CVEs, run the KEV / OSV / EPSS /
end-of-support look-ups, and download the separate SCA workbook. It runs this same Python
package inside the browser tab using [Pyodide](https://pyodide.org), so both versions produce
identical files.

- Your SBOM is processed in the browser tab and is not uploaded. Look-ups send only
  component identifiers and CVE IDs to the services listed in the table below.
- It needs an internet connection the first time, to load the Pyodide runtime (about 12 MB)
  from cdn.jsdelivr.net. Everything else is inside the one HTML file.
- Risk assessments and risk controls are written in Excel, not in the page: download the
  SCA workbook, fill it in, then open it in the page again to export it.
- Some look-up services may refuse requests that come from a web page. The page reports
  which ones failed and carries on. The command line is not affected by this.

After changing anything under `src/sbomtool/`, rebuild the page with `python web/build.py`
(the test suite fails if you forget).

The same page is also published on the SecureMed website at
<https://www.securemed.services/tools.html>. That copy is built with
`python web/build.py --site DIR`, which loads the Pyodide runtime from a `pyodide/` folder
next to the page instead of a CDN; the website's `tools/sync-tools.py` runs it and fetches
the runtime pinned in `web/pyodide-runtime.json`.

## Install the command-line version

Needs Python 3.9 or newer.

```bash
pip install git+https://github.com/aaron-securemed-services/SBOM-TOOL.git
```

Or, from a downloaded copy of this repository:

```bash
pip install -e .
```

## Five-minute tour

The `examples/` folder holds an SBOM for a fictional infusion pump.

**1. Machine readable → Excel**

```bash
sbomtool to-excel examples/infusion-pump.cdx.json -o pump.xlsx
```

Open `pump.xlsx`. The *Components* sheet has one row per component. The grey *EOS Status*
column is a live formula: change an end-of-support date and the status and colour change.

**2. Excel → machine readable**

```bash
sbomtool to-sbom pump.xlsx -o pump.cdx.json
```

```bash
sbomtool to-sbom pump.xlsx --format spdx -o pump.spdx.json
```

To write an SBOM by hand, start from a blank workbook:

```bash
sbomtool template -o my-device.xlsx --example
```

**3. Software composition analysis**

```bash
sbomtool sca examples/infusion-pump.cdx.json --kev --add-cve log4j-core=CVE-2021-44228 --add-cve openssl=CVE-2022-0778 -o pump-sca.xlsx
```

This writes a *separate* workbook, leaving the SBOM untouched. It contains the components, a
*Vulnerabilities* sheet (one row per CVE per component), an *SCA Summary* and an
*FDA Gap Check*. Fill in the **Analysis Status**, **Safety & Security Risk Assessment** and
**Risk Controls** columns in Excel, then turn the analysis back into a machine-readable file
with the vulnerabilities embedded:

```bash
sbomtool to-sbom pump-sca.xlsx -o pump-with-vex.cdx.json
```

**4. Gap check on its own**

```bash
sbomtool check examples/infusion-pump.cdx.json
```

## The SCA command

`sbomtool sca INPUT` accepts a JSON SBOM or a workbook. With no options it works offline on
whatever is already in the file. You can also add CVEs by typing rows into the
*Vulnerabilities* sheet and running `sca` again on that workbook; nothing you typed is
overwritten, look-ups only fill blank cells.

| Option | What it does | Data source |
|---|---|---|
| `--add-cve REF=CVE-ID` | Add a CVE to the component with that Ref ID (repeatable) | you |
| `--kev` | Flag listed CVEs that are in the KEV catalog, with date added, due date and ransomware use | cisa.gov, falling back to CISA's GitHub mirror |
| `--kev-file FILE` | Same, using a catalog JSON you downloaded (offline classrooms) | local file |
| `--osv` | Find vulnerabilities for components that have a **purl** | api.osv.dev |
| `--nvd` | Find vulnerabilities for components that have a **CPE**, and fill in scores for CVEs you typed. Slow (rate limited) unless `NVD_API_KEY` is set | services.nvd.nist.gov |
| `--epss` | Add EPSS exploit-probability scores | api.first.org |
| `--eol` | Fill **blank** end-of-support dates for well-known products | endoflife.date |
| `--online` | Shortcut for `--eol --osv --kev --epss` | all of the above |

Only component identifiers (purl, CPE, CVE ID, product name) are sent to these services. The
device name, manufacturer and your analysis text never leave your computer.

End-of-support status is calculated as: **Past end of support**, **End of support within
12 months**, **Supported**, **Unsupported (no date given)** or **Unknown**.

## Workbook layout

| Sheet | Purpose | Read back by the tool? |
|---|---|---|
| Start Here | Disclaimer, instructions, column guide | no |
| SBOM Info | Device, manufacturer, SBOM author, timestamp, generation context | yes |
| Components | One row per component: identifiers, supplier, dependencies, level of support, EOS date | yes (except grey columns) |
| Vulnerabilities | One row per CVE per component: severity, KEV, EPSS, status, risk assessment, controls | yes (except grey columns) |
| SCA Summary | Counts and a per-component roll-up (snapshot) | no |
| FDA Gap Check | Missing or weak items, with where the expectation comes from | no |

Columns are matched by header name, so you may reorder or hide columns, but do not rename
the headers or the sheets.

## Where the FDA-specific fields go in each format

| Field | CycloneDX 1.6 | SPDX 2.3 |
|---|---|---|
| End-of-support date | component property `cdx:lifecycle:milestone:endOfSupport` (official CycloneDX property taxonomy) | package `validUntilDate` (native field) |
| Level of support | component property `sbomtool:supportLevel` | package annotation `sbomtool:supportLevel=...` |
| Origin (commercial / open source / off-the-shelf) | component property `sbomtool:origin` | package annotation |
| Vulnerabilities and analysis (VEX) | `vulnerabilities[]` with `analysis.state`, `analysis.justification`, `analysis.detail`, `recommendation` | CVE IDs only, as `SECURITY / advisory` external references |
| KEV and EPSS | vulnerability properties `sbomtool:kev*`, `sbomtool:epss` | not carried |

Neither format has a standard field for "level of support", so the `sbomtool:*` names are
specific to this tool. Other tools will show them as custom properties but will not
interpret them. That gap between the regulation and the formats is itself worth discussing
in class.

## What FDA expects

See [docs/FDA-EXPECTATIONS.md](docs/FDA-EXPECTATIONS.md) for a study guide covering
section 524B of the FD&C Act, the premarket cybersecurity guidance, the SBOM minimum
elements, known-vulnerability assessment, KEV and end-of-support, with links to the primary
sources.

## Limitations

- Reads **JSON only**: CycloneDX 1.4 to 1.6 and SPDX 2.2 / 2.3. No XML, no SPDX tag-value,
  no SPDX 3.
- Keeps the fields listed above. Anything else in an input SBOM (file-level data, services,
  signatures, evidence, pedigree, extra hashes) is dropped on conversion, so a round trip
  through Excel is not lossless for SBOMs made by other tools.
- Vulnerability matching is only as good as the identifiers. A component with no purl or CPE
  gets no automatic findings, and "no findings" never means "no vulnerabilities".
- End-of-support dates from endoflife.date are community-maintained and matched by product
  name and version prefix. Confirm every date with the supplier.
- The gap check is a simple study aid. A clean result does not mean an SBOM would be
  accepted by FDA.
- The online look-ups other than the KEV download were tested against recorded example
  responses, not the live services.
- The browser version was tested in Chromium with the Pyodide runtime served locally; loading
  it from the public CDN and the look-ups from a web page were not tested live.
- Text from an SBOM is always written to Excel as plain text, so a component name that
  starts with `=` cannot run as a formula. Treat any workbook from an unknown source with
  the usual care all the same.

## Development

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

The tests validate the tool's output against the official CycloneDX 1.6 and SPDX 2.3 JSON
schemas, which are copied into `tests/schemas/` from the
[CycloneDX](https://github.com/CycloneDX/specification) and
[SPDX](https://github.com/spdx/spdx-spec) specification repositories.

`python examples/build_examples.py` regenerates the example outputs.

## License

[MIT](LICENSE). The openpyxl and et_xmlfile wheels in `web/vendor/` (embedded in the web
page) are MIT licensed by their authors; the JSON schemas in `tests/schemas/` come from the
CycloneDX (Apache-2.0) and SPDX specification projects.
