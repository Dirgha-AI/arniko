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

## Disclaimer

Dirgha produces cryptographically signed, offline-verifiable technical evidence for your engineering, security, and audit teams. Formal conformity declarations, legal attestations, and third-party certifications remain under the authority of your organization and accredited auditors.
