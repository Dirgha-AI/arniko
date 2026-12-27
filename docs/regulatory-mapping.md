# EU CRA and IEC 62443 mapping

This page is the cited clause table behind `arniko annex` and `arniko compliance`.
It maps the evidence a scan produces to clauses in two instruments.
It is an evidence mapping, not a certification or a declaration of conformity.

## Sources

| Instrument | Reference | Source |
| --- | --- | --- |
| Cyber Resilience Act | Regulation (EU) 2024/2847, OJ L, 2024/2847, 20.11.2024 | [EUR-Lex ELI](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) (CELEX 32024R2847) |
| IEC 62443-4-2 | IEC 62443-4-2:2019, component requirements | [IEC webstore 34421](https://webstore.iec.ch/en/publication/34421) |
| IEC 62443-4-1 | IEC 62443-4-1:2018, clause 9 | [IEC webstore 33615](https://webstore.iec.ch/en/publication/33615) |

Clause identifiers below match the instruments as published.
The annex generator reads the same identifiers from `src/compliance/annex/clauses.ts` and `src/compliance/control-mappings.ts`.
`tests/compliance/regulatory-mapping.test.ts` holds this page to those tables.

## Cyber Resilience Act (Regulation (EU) 2024/2847)

### Article 14 — reporting obligations of manufacturers

| Clause | Requirement | Arniko evidence | Annex status |
| --- | --- | --- | --- |
| Art. 14(1) | Notify an actively exploited vulnerability to the CSIRT and ENISA through the single reporting platform | The finding record is an input; the scanner does not notify | `not_evidenced` (process) |
| Art. 14(2)(a) | Early warning within 24 hours of becoming aware of an actively exploited vulnerability | None; timing is a manufacturer process | `not_evidenced` (process) |
| Art. 14(2)(b) | Vulnerability notification within 72 hours of becoming aware | None; the scanner does not send notifications | `not_evidenced` (process) |
| Art. 14(2)(c) | Final report within 14 days after a corrective or mitigating measure is available | None; the final report is a manufacturer document | `not_evidenced` (process) |
| Art. 14(3) | Notify a severe incident to the CSIRT and ENISA through the single reporting platform | None; the scanner does not detect or report incidents | `not_evidenced` (process) |
| Art. 14(4)(a) | Severe incident early warning within 24 hours of becoming aware | None; timing is a manufacturer process | `not_evidenced` (process) |
| Art. 14(4)(b) | Severe incident notification within 72 hours of becoming aware | None; the scanner does not send notifications | `not_evidenced` (process) |
| Art. 14(4)(c) | Severe incident final report within one month after the incident notification | None; the report is a manufacturer document | `not_evidenced` (process) |

### Annex I Part I — cybersecurity properties of products with digital elements

| Clause | Requirement | Arniko evidence | Annex status |
| --- | --- | --- | --- |
| Annex I Part I(1) | Appropriate level of cybersecurity based on the risks | Findings and coverage are inputs to the risk assessment | `not_evidenced` (process) |
| Annex I Part I(2)(a) | Made available without known exploitable vulnerabilities | All open findings across `sast`, `secrets`, `sca`, `iac` and `container` | `finding` |
| Annex I Part I(2)(b) | Secure by default configuration, including reset to the original state | None; default configuration is a product property | `not_evidenced` (process) |
| Annex I Part I(2)(c) | Vulnerabilities addressed through security updates | None; the update mechanism is a product property | `not_evidenced` (process) |
| Annex I Part I(2)(d) | Protection from unauthorised access | Authentication, authorisation and credential findings | `finding` |
| Annex I Part I(2)(e) | Confidentiality of stored, transmitted or processed data | Information exposure, cleartext storage and exposed-secret findings | `finding` |
| Annex I Part I(2)(f) | Integrity of data, commands, programs and configuration | Integrity, malicious-code and weak-cryptography findings | `finding` |
| Annex I Part I(2)(g) | Data minimisation | None; data minimisation is a design property | `not_evidenced` (process) |
| Annex I Part I(2)(h) | Availability of essential and basic functions | None; availability is a runtime property | `not_evidenced` (process) |
| Annex I Part I(2)(i) | Minimise negative impact on other devices or networks | None; runtime impact is not observed | `not_evidenced` (process) |
| Annex I Part I(2)(j) | Limit attack surfaces, including external interfaces | Injection findings and configuration findings that expose services | `finding` |
| Annex I Part I(2)(k) | Reduce the impact of an incident | None; exploitation mitigation is a runtime property | `not_evidenced` (process) |
| Annex I Part I(2)(l) | Record and monitor relevant internal activity, with an opt-out | Log injection and sensitive-data-in-logs findings | `finding` |
| Annex I Part I(2)(m) | Secure and easy permanent removal of data and settings | None; data removal is a product feature | `not_evidenced` (process) |

### Annex I Part II — vulnerability handling requirements

| Clause | Requirement | Arniko evidence | Annex status |
| --- | --- | --- | --- |
| Annex I Part II(1) | Identify and document vulnerabilities and components, including an SBOM | SBOM artefact and dependency findings | `artefact` (`sbom`) |
| Annex I Part II(2) | Address and remediate vulnerabilities without delay | Open findings and fix suggestions; remediation timing is not observed | `not_evidenced` (process) |
| Annex I Part II(3) | Apply effective and regular tests and reviews of the security of the product | Scan coverage record for this run | `artefact` (`scan_coverage`) |
| Annex I Part II(4) | Share and publicly disclose information about fixed vulnerabilities | None; disclosure is a manufacturer act | `not_evidenced` (process) |
| Annex I Part II(5) | Put in place and enforce a coordinated vulnerability disclosure policy | None; the policy is a manufacturer document | `not_evidenced` (process) |
| Annex I Part II(6) | Facilitate sharing of vulnerability information, including a contact address | None; the contact is a manufacturer process | `not_evidenced` (process) |
| Annex I Part II(7) | Provide mechanisms to securely distribute updates | None; update distribution is a manufacturer process | `not_evidenced` (process) |
| Annex I Part II(8) | Disseminate security updates without delay and free of charge | None; update dissemination is a manufacturer process | `not_evidenced` (process) |

## IEC 62443

| Clause | Requirement | Arniko evidence | Annex status |
| --- | --- | --- | --- |
| 62443-4-1 SVV-1 | Security requirements testing (62443-4-1 clause 9) | `sast` findings | `finding` |
| 62443-4-2 CR 1.1 | Human user identification and authentication | `sast` findings | `finding` |
| 62443-4-2 CR 1.5 | Authenticator management | `secrets` and `sast` findings | `finding` |
| 62443-4-2 CR 2.1 | Authorization enforcement | `sast` findings | `finding` |
| 62443-4-2 CR 2.8 | Auditable events | `sast` findings | `finding` |
| 62443-4-2 CR 3.1 | Communication integrity | `sast` findings | `finding` |
| 62443-4-2 CR 3.2 | Protection from malicious code | `sast` and `supply_chain` findings | `finding` |
| 62443-4-2 CR 3.4 | Software and information integrity | `sast` and `supply_chain` findings | `finding` |
| 62443-4-2 CR 3.5 | Input validation | `sast` findings | `finding` |
| 62443-4-2 CR 4.1 | Information confidentiality | `sast` and `secrets` findings | `finding` |
| 62443-4-2 CR 4.3 | Use of cryptography | `sast` findings | `finding` |
| 62443-4-2 CR 5.1 | Network segmentation | `sast` and `iac` findings | `finding` |
| 62443-4-2 CR 7.6 | Network and security configuration settings | `iac` and `container` findings | `finding` |
| 62443-4-2 CR 7.7 | Least functionality | `iac` and `container` findings | `finding` |
| 62443-4-2 CR 7.8 | Control system component inventory | `sca` findings and the SBOM artefact | `finding` (requires `sbom`) |

## What the mapping does not claim

- A `met` clause means the evidence this run produces is present and complete, and no open finding maps to it.
- A `not_evidenced` clause is a gap in this run's evidence, not a finding that the requirement is unmet.
- Process obligations, runtime properties and certification stay outside a scanner's evidence.
- The annex is not a certification, an audit opinion or a declaration of conformity.

## Reproduce

```bash
arniko scan --format json -o scan.json
arniko sbom --format cyclonedx-json -o bom.cdx.json
arniko annex --findings scan.json --sbom bom.cdx.json --output annex.md --json annex.json
arniko compliance --findings scan.json --frameworks iec62443 --format json
```
