# `src/report/` — the `dirgha.evidence/v1` evidence envelope
## Purpose
One canonical evidence envelope for the enterprise report: twelve core sections
and the appendices, defined in `schema/evidence-1.schema.json` and built by
`src/report/evidence.ts`. Framework views and the Executive 360 dossier are
deterministic projections over it and add no facts of their own.
## Invariants
- **One envelope, thirteen sections.** `EVIDENCE_SECTIONS` names the sections;
  the schema and the types describe one document (`tests/contract/evidence.test.ts`).
- **The seven acceptance gates run on every build.** `acceptanceViolations`
  checks unknown policy input, reproduce URIs, CRA clocks, SBOM scope, control
  evidence, SLSA fail-closed behaviour and the `complete` boundary. A violation
  throws `EvidenceAcceptanceError`; nothing is repaired (`src/report/evidence.ts`).
- **The identity binding is a typed placeholder.** Section 1 carries
  `identity_id`, `posture_attestation_digest` and `avatar_delegation_chain`;
  Section 3 names the executing workstation. Until the dirgha-identity crate
  lands (SANC-467) the fields are null, empty and `placeholder`.
- **The disclaimer is the approved wording.** Section 2 carries
  `EVIDENCE_DISCLAIMER` verbatim; the schema pins it as a constant.
- **The schema is internal until the first paid pilot.** No public URL and no
  open-standard claim before an enterprise buyer validates the field names.
## Tests
```bash
pnpm vitest run tests/contract/evidence.test.ts
```
## Owner
Department 4 — Contract and reporting.
## Never
- Never let a projection add a fact the envelope does not carry.
- Never call a control compliant, passed or clean from an absent finding.
- Never publish the schema openly before an enterprise buyer validates it.
