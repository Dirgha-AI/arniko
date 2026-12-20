# `src/compliance/license/` — licence compliance

## Purpose

Read every component's declared licence from SBOM/SCA data, normalize it to
SPDX, classify it, and judge it against a declarative policy. The command is
`arniko licenses`; the report is a summary, a per-component table and the JSON
a pipeline reads.

## Invariants

- **The manifest's expression is kept.** Every component carries `original`,
  exactly as written, beside `normalized`, the canonical SPDX expression. A
  normalization can be checked; it is never the only copy.
- **A malformed expression is not an unknown licence.** Malformed says the data
  is broken; unknown says the obligations are unread. Both are reported, and
  neither is permission.
- **The class is the best alternative.** `OR` is a choice, so
  `MIT OR GPL-3.0-only` is permissive; `AND` applies every term, so
  `MIT AND GPL-3.0-only` is copyleft.
- **A dev-only component is reported, not silently dropped.** `excluded` scope
  is dev. It is judged only when the policy says so, and a deny there fails
  only with `failOnDev`.
- **The gate fails closed.** An unreadable policy or SBOM exits 2. A component
  with no licence, an unknown id or a broken expression is review or deny,
  never allow by omission.
- **A boundary exception is written.** It names a weak-copyleft id, carries a
  reason, and a strong-copyleft id is refused when the policy is read.
- **Exit codes are the `arniko.policy/1` codes**: 0 pass, 1 violation, 2 error.
- **The policy is one shape, read one way.** A standalone
  `arniko.license-policy/1` file and the `licenses` section of an
  `arniko.policy/1` document share `readLicensePolicySection`; `arniko licenses`
  decides through `src/policy/licenses.ts`, so the CLI has no second opinion.

## Tests

```bash
pnpm vitest run tests/compliance/license-spdx.test.ts \
  tests/compliance/license-findings.test.ts \
  tests/compliance/license-policy.test.ts \
  tests/compliance/license-report.test.ts \
  tests/compliance/license-cli.test.ts
```

The SPDX matrix covers aliases, case, deprecated ids, `AND`/`OR`/`WITH`,
parentheses and every malformed shape. The findings test reads the CycloneDX
and SPDX fixtures for one component per class. The policy test pins 0/1/2 for
allow, deny, review, boundary and unreadable inputs.

The report test checks that both expressions reach the table. The CLI test
covers flags, formats, `--output`, a live tree and the error paths.

## Owner

Department 4 — Contract and reporting.

## Never

- Never call an unknown licence permissive, or a malformed one unknown.
- Never drop a component because it is dev-only; report it and say whether it
  was judged.
- Never let a missing policy or SBOM turn into exit 0.
- Never accept a boundary exception without a written reason, or for strong
  copyleft.
- Never treat this report as legal advice; it records a reading and a decision.
