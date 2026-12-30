# Enterprise evidence report

`dirgha.evidence/v1` is the machine-readable audit bundle behind the enterprise
report. It has thirteen sections: twelve core sections and the appendices. The
schema is `schema/evidence-1.schema.json`; the builder is `src/report/evidence.ts`.
The schema is internal until the first paid pilot validates the field names.

| # | Section | What it carries |
| --- | --- | --- |
| 1 | `document_integrity` | Report id, digest, signature, revocation and identity binding |
| 2 | `report_administration` | Title, owner, review status, marker and disclaimer |
| 3 | `entity_role_boundaries` | Organisation, role, boundary, decision and enforcement points |
| 4 | `observation_period_clocks` | Start, completion, cutoff, timezone and commit time |
| 5 | `target_execution_scope` | Target, digests, included and excluded files, versions |
| 6 | `framework_assessment_configuration` | Frameworks, scanners, rulesets, policy bundle and gaps |
| 7 | `security_properties_requirements` | Intended use, risk assessment, requirements and residual risk |
| 8 | `findings_control_observations` | Normalised findings and control observations |
| 9 | `evidence_reproducibility` | Evidence rows, commands, hashes and reproduce URIs |
| 10 | `vulnerability_remediation_disclosure` | Vulnerabilities, CRA clocks, SBOM notification and tool status |
| 11 | `exceptions_incidents_corrective_action` | Exceptions, incidents and corrective action |
| 12 | `independent_assurance` | Separate assurance blocks and named audits |
| 13 | `appendices` | Evidence index, coverage ledger, SBOM and SLSA references |

Section 1 carries `identity_id`, `posture_attestation_digest` and
`avatar_delegation_chain`; Section 3 names the executing workstation. The fields
are a typed placeholder until the dirgha-identity crate lands. Seven acceptance
gates run on every envelope and throw on a violation.

Sections 3, 5, 6 and 10 also carry the outline's remaining fields. Section 3
adds component type, component boundary, trust interfaces, intended operational
environment, associated risks, manufacturer contact and importer or distributor.

Section 5 adds asset path, asset inode and exclusion mtimes. Section 6 adds
build, signature and typosquat policies, hash pinning, external dependency pins
and MCP rule ids. Section 10 adds operational readiness and coordinated
disclosure details. The builder defaults each field to null or empty until a
caller supplies it.

## Framework projections

`src/report/projections.ts` turns one envelope into deterministic views for
three frameworks, in this order:

| Framework | Version | Overlay | Clocks |
| --- | --- | --- | --- |
| `eu_cra` | Regulation (EU) 2024/2847 | EU CRA reporting clocks | 24-hour early warning, 72-hour notification, 14-day final report |
| `iec_62443_4_2` | IEC 62443-4-2:2019 | — | — |
| `nis2` | Directive (EU) 2022/2555 | UK NCSC CAF / Energy Supply-Chain Resilience | — |

A projection reads the envelope and adds no facts of its own. Each control
carries one status: `evidenced`, `finding_open`, `warning`, `not_evidenced`,
`not_applicable` or `undecided`. A process obligation is `not_evidenced`; an
open finding is `finding_open`; a warning stays a warning; a skipped, missing or
undecided observation is never a pass. Each control keeps the scope, tested
item, observation framework and evidence references of the observations and
findings that support its status. Observations are selected by the projection's
framework (`cra` and `iec62443` are recognized aliases), so an observation from
another framework is ignored even when the control id matches. Coverage is
complete only when the counts agree: every requested scanner completed with
none skipped or failed. Acceptance gate 3 rejects timestamps that are not real
calendar dates before any clock arithmetic runs. The CRA clock rows carry the
24-hour early warning and 72-hour notification deadlines from awareness, the
14-day vulnerability and one-month incident final-update deadlines, and the
anchors (`awareness_at`, `corrective_measure_available_at`, `notification_at`,
`reported_to_authority_at`). The projection repeats the report id, the
canonical payload digest and the approved disclaimer.

The IEC 62443-4-2 view lists all 58 base component requirements from the 2019
table of contents, plus the 62443-4-1 clause 9 SVV-1 testing clause. A CR with
no mapped finding or framework-scoped observation is `not_evidenced`. The NIS2
view lists every Article 21(2) measure (a) to (j), Article 21(3), the Article
23 reporting obligations and the CAF overlay. Article 23 rows are process
obligations, stay `not_evidenced`, and carry no findings or evidence references.
The envelope holds no separate NIS2 notification ledger and the CRA clocks are
not reused. The matrices live in `src/report/matrices.ts`.

## Executive 360 dossier

`src/report/executive360.ts` renders the two-page dossier from the envelope and
its projections: the operational risk snapshot and policy posture on page 1,
the staged remediation queue and the cryptographic audit trail on page 2. It
takes no clock, no random id and no input beyond the envelope, so two renders
of one envelope are byte-identical. The dossier repeats the approved disclaimer
and never calls a control compliant, passed or clean.

## Disclaimer

Dirgha produces cryptographically signed, offline-verifiable technical evidence for your engineering, security, and audit teams. Formal conformity declarations, legal attestations, and third-party certifications remain under the authority of your organization and accredited auditors.
