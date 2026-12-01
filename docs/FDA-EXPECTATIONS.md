# What FDA expects from a medical device SBOM: a study guide

> **For learning purposes only.** This is a teaching summary, not legal or regulatory advice,
> and it has not been reviewed by FDA. Guidance documents change. Always read the current
> primary sources linked at the end before relying on anything here.
>
> *How this guide was prepared (December 2026):* dates and document versions were checked by
> web search. The primary FDA and CISA documents could not be opened directly while writing,
> so wording is paraphrased rather than quoted, and section numbers should be confirmed
> against the documents themselves.

## 1. The law: section 524B of the FD&C Act

Section 524B, "Ensuring Cybersecurity of Devices", was added by section 3305 of the Food and
Drug Omnibus Reform Act (part of the Consolidated Appropriations Act, 2023). It took effect
on **29 March 2023**, and FDA has been able to refuse to accept submissions lacking the
required information since **1 October 2023**.

It applies to premarket submissions (510(k), De Novo, PMA, PDP, HDE) for a **cyber device**,
meaning a device that:

1. includes software validated, installed or authorized by the sponsor as a device or in a device;
2. has the ability to connect to the internet; and
3. contains technological characteristics that could be vulnerable to cybersecurity threats.

For a cyber device, the sponsor must:

| 524B(b) | Requirement |
|---|---|
| (1) | Submit a **plan to monitor, identify and address postmarket vulnerabilities** and exploits, including coordinated vulnerability disclosure. |
| (2) | Design, develop and maintain processes giving reasonable assurance that the device and related systems are cybersecure, and provide **updates and patches**: on a regular cycle for known unacceptable vulnerabilities, and as soon as possible out of cycle for critical ones. |
| (3) | Provide a **software bill of materials, including commercial, open-source and off-the-shelf software components**. |
| (4) | Comply with any further requirements FDA sets by regulation. |

The SBOM is therefore a *statutory* requirement. The detail of what it should contain comes
from guidance.

## 2. The guidance

**"Cybersecurity in Medical Devices: Quality Management System Considerations and Content
of Premarket Submissions"** is the document reviewers work from.

| Version | What changed |
|---|---|
| 27 September 2023 | First final version; introduced the SBOM and vulnerability-assessment recommendations. |
| 27 June 2025 | Added a section on how FDA interprets section 524B (who is a cyber device, what each 524B(b) item needs). |
| **3 February 2026 (current)** | Aligned with the Quality Management System Regulation (QMSR), which took effect on 2 February 2026 and incorporates ISO 13485:2016. References to the old Part 820 Quality System regulation became ISO 13485 references; the title changed from "Quality System" to "Quality Management System". The SBOM recommendations were not the focus of this revision. |

Guidance is formally non-binding, but in practice it is the standard a submission is
measured against.

### 2.1 What the SBOM should contain

FDA recommends a **machine-readable** SBOM (it does not mandate a format; CycloneDX and SPDX
are the two in common use) that covers the manufacturer's own software and all third-party
components, including the dependencies of those components.

It should contain the **minimum (baseline) elements** from NTIA's 2021 work:

| Minimum element | Column in this tool |
|---|---|
| Supplier name | Supplier |
| Component name | Component Name |
| Version of the component | Version |
| Other unique identifiers | PURL, CPE, Hash |
| Dependency relationship | Depends On |
| Author of SBOM data | SBOM Info → SBOM Author |
| Timestamp | SBOM Info → SBOM Timestamp |

**In addition**, for each component FDA asks for two things that the NTIA elements and the
SBOM formats do not natively cover:

| FDA addition | Meaning | Column in this tool |
|---|---|---|
| **Software level of support** | Whether the component is, for example, *actively maintained*, *no longer maintained* or *abandoned*. | Level of Support |
| **End-of-support date** | The date the supplier stops supporting that version. | End-of-Support Date |

These may be supplied inside the SBOM or as a separate addendum. If the manufacturer cannot
obtain the information, FDA expects a **justification** in the submission. In this tool the
justification goes in *EOS Source / Justification*.

### 2.2 Known vulnerabilities

Alongside the SBOM, the submission should identify **all known vulnerabilities** in the
device and its components. The guidance points to the **CISA Known Exploited Vulnerabilities
(KEV) catalog** as a source to check. For each known vulnerability the manufacturer should
provide:

- a **safety and security risk assessment**, considering impact on the device and the system
  it works in; and
- details of the **safety and security risk controls** that address it.

This is why the *Vulnerabilities* sheet has free-text columns for the assessment and the
controls, not only a CVSS score. A CVSS score describes the vulnerability in general; FDA
wants to know whether it is exploitable **in this device** and what that would mean for the
patient. The Analysis Status column uses the VEX states (`in_triage`, `exploitable`,
`not_affected`, `resolved`, `false_positive`) so that the conclusion is machine-readable too.

### 2.3 Why end-of-support matters so much for devices

A hospital may use a device for 10 to 15 years or more, far longer than most software
components are maintained. A component past end of support receives no security fixes, so
every new vulnerability in it becomes the device manufacturer's problem to assess and
control. Reviewers therefore look at EOS dates against the device's expected service life,
and at what the manufacturer plans to do when support ends (upgrade, replace, pay for
extended support, or apply compensating controls). The same information feeds the
postmarket plan required by 524B(b)(1) and the update commitments in 524B(b)(2).

### 2.4 After clearance

The SBOM is not a one-time deliverable. It should be kept current as software changes, used
for ongoing vulnerability monitoring, and made available to device users (the guidance's
labeling recommendations include giving users the SBOM or a way to obtain it). See also FDA's
2016 guidance on *Postmarket Management of Cybersecurity in Medical Devices*.

## 3. The minimum elements have been updated (CISA, 2026)

On **29 July 2026** CISA, with NSA and international partners, published the **"2026 Minimum
Elements for a Software Bill of Materials (SBOM)"**, replacing the 2021 NTIA list after a
draft and public comment period in 2025. It expands the 7 original elements to 17 data
fields. Reported additions include:

- **Component hash** (value and algorithm) and **component license**;
- at least one machine-processable identifier per component;
- **SBOM tool name and version**, **SBOM data format name and version**, **SBOM version**;
- **generation context** (the lifecycle phase in which the SBOM was produced);
- **SBOM author signature**;
- "supplier" clarified as the **component producer**.

It carries no compliance deadline of its own, and FDA's guidance still refers to the 2021
elements. A careful manufacturer will track both. This tool's gap check reports missing 2021
elements and FDA additions as *High* or *Medium*, and missing 2026-only elements as *Info*.
Check Appendix A of the CISA document for the exact field names.

## 4. Related standards and guidance worth knowing

| Document | Why it matters |
|---|---|
| IMDRF N73 (2023), *Principles and Practices for Software Bill of Materials for Medical Device Cybersecurity* | International consensus on generating, distributing and using device SBOMs. |
| IMDRF N60 (2020) and N70 (2023) | Device cybersecurity principles, and legacy devices (the end-of-support problem at device level). |
| ANSI/AAMI SW96:2023 | Security risk management for device manufacturers; FDA-recognized. |
| IEC 81001-5-1 | Secure product lifecycle for health software. |
| AAMI TIR57, TIR97 | Premarket and postmarket security risk management. |
| CISA KEV catalog | Vulnerabilities known to be exploited in the wild; a prioritisation signal, not a complete list. |
| VEX (CycloneDX VEX, CSAF, OpenVEX) | Machine-readable statements of whether a product is affected by a vulnerability. |

## 5. Classroom exercises

1. Run `sbomtool check examples/infusion-pump.cdx.json`. For each *High* finding, decide
   whether you would fix the SBOM or write a justification, and draft it.
2. Three components in the example have no level of support or EOS date. Research them,
   fill the workbook in, and record your source for each.
3. The Linux kernel and OpenSSL in the example are past end of support. Write the risk
   assessment and the plan you would put in a submission.
4. Run the SCA with `--kev`. Why is a KEV-listed CVE treated differently from one with the
   same CVSS score that is not listed?
5. The zlib CVE is marked `not_affected`. What evidence would you want before accepting that
   justification?
6. Export the completed analysis to CycloneDX and find where each Excel column ended up in
   the JSON. Which FDA fields had no standard home?

## Primary sources

- FDA, [Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket) ([PDF](https://www.fda.gov/media/119933/download))
- FDA, [Cybersecurity](https://www.fda.gov/medical-devices/digital-health-center-excellence/cybersecurity) (FAQs on section 524B)
- NTIA, [The Minimum Elements for a Software Bill of Materials (2021)](https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom)
- CISA, [2026 Minimum Elements for a Software Bill of Materials](https://www.cisa.gov/sites/default/files/2026-07/2026_cisa_sbom_minimum_elements_508c.pdf)
- CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- IMDRF, [Principles and Practices for Software Bill of Materials for Medical Device Cybersecurity (N73)](https://www.imdrf.org/documents/principles-and-practices-software-bill-materials-medical-device-cybersecurity)
- CycloneDX, [lifecycle property taxonomy](https://github.com/CycloneDX/cyclonedx-property-taxonomy/blob/main/cdx/lifecycle.md)
- SPDX, [specification 2.3](https://spdx.github.io/spdx-spec/v2.3/)

Secondary sources used to confirm dates and versions:

- DLA Piper, [FDA issues revised cybersecurity premarket submission guidance](https://www.dlapiper.com/en-us/insights/publications/2026/02/fda-issues-revised-cybersecurity-premarket-submission-guidance) (February 2026)
- RAPS, [FDA premarket cybersecurity guidance clarifies SBOM](https://www.raps.org/resource/fda-premarket-cybersecurity-guidance-clarifies-sbo.html)
- Help Net Security, [CISA sets a new SBOM baseline](https://www.helpnetsecurity.com/2026/07/30/cisa-sbom-guidance-updated/) (July 2026)
- FOSSA, [CISA releases the 2026 SBOM minimum elements](https://fossa.com/blog/cisa-releases-2026-minimum-sbom-elements/)
