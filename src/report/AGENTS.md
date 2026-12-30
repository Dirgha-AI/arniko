# `src/report/` — the `dirgha.evidence/v1` evidence envelope
## Purpose
One canonical evidence envelope for the enterprise report: twelve core sections
and the appendices, defined in `schema/evidence-1.schema.json` and built by
`src/report/evidence.ts`. Framework views (`src/report/projections.ts`) and the
Executive 360 dossier (`src/report/executive360.ts`) are deterministic
projections over it and add no facts of their own. The clause matrices the
projections enumerate live in `src/report/matrices.ts`.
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
- **The schema carries the full approved outline.** Sections 3, 5, 6 and 10
  include the component boundary fields, asset path and inode, exclusion
  mtimes, build, signature and typosquat policies, hash pinning, external
  dependency pins, MCP rule ids, operational readiness and coordinated
  disclosure details. The builder defaults them to null or empty
  (`tests/contract/evidence.test.ts`).
- **The schema is internal until the first paid pilot.** No public URL and no
  open-standard claim before an enterprise buyer validates the field names.
- **Framework views are deterministic projections.** `projectFramework` and
  `projectFrameworks` read one envelope and add no facts; EU CRA, IEC 62443-4-2
  and NIS2 ship in that order; NIS2 leads with the UK NCSC CAF / Energy
  Supply-Chain Resilience overlay and EU CRA carries the reporting clocks. A
  control status is `evidenced`, `finding_open`, `warning`, `not_evidenced`,
  `not_applicable` or `undecided`. Each control keeps the scope, tested item,
  framework and evidence references of the observations and findings that
  support it; observations are framework-scoped (`cra` and `iec62443` are
  aliases); coverage is complete only when the counts agree, and the CRA clock
  rows keep the 24-hour, 72-hour, 14-day and one-month deadlines with their
  anchors. Acceptance gate 3 rejects invalid calendar timestamps before clock
  arithmetic (`tests/contract/evidence-projections.test.ts`).
- **Every clause in the matrix is named.** The IEC 62443-4-2 view lists all 58
  base CRs plus 62443-4-1 SVV-1; the NIS2 view lists Article 21(2)(a) to (j),
  Article 21(3), the Article 23 reporting obligations and the CAF overlay.
  Article 23 rows are process obligations, stay `not_evidenced` and carry no
  findings or evidence references; the CRA clocks are never reused as NIS2
  clocks (`src/report/matrices.ts`).
- **The Executive 360 dossier is two pages and byte-identical.**
  `renderExecutive360` takes no clock, no random id, no caller-supplied
  projection and no input beyond the envelope; two renders of one envelope are
  equal (`tests/contract/evidence-projections.test.ts`).
## Tests
```bash
pnpm vitest run tests/contract/evidence.test.ts tests/contract/evidence-projections.test.ts
```
## Owner
Department 4 — Contract and reporting.
## Never
- Never let a projection add a fact the envelope does not carry.
- Never call a control compliant, passed or clean from an absent finding.
- Never publish the schema openly before an enterprise buyer validates it.
