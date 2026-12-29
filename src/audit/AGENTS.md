# `src/audit/` — the audit trail

## Purpose

Record who did what, when, to which resource, and whether it was allowed. The
rows are the evidence a regulated customer's auditor reads; `src/integrations/siem.ts`
owns the hash chain that makes tampering visible.

## Invariants

- **Three outcomes exist:** `success`, `denied`, `error`. A denied request is
  recorded as `denied`, not omitted.
- **Severity is the caller's, and a denial is recorded louder than a success.**
  The service defaults to `info`; the routes set `medium` for a role refusal, so
  a reviewer can filter without reading every row.
- **Actions are dotted verbs from a fixed vocabulary** (`scan.create`,
  `findings.read`, `project.list`). A free-text action is a review finding.
- **A principal is required.** An audit record carries `userId`,
  `organisationId` and the role in force at the time.
- **The chain is seeded from the last persisted hash**, so a restart does not
  silently break tamper evidence. `verifyChainIntegrity` recomputes it from the
  stored rows and reports the first index that fails.
- **A failed audit write is logged at error level** and does not crash the
  request; the log line is the record of the loss.
- **A deliberation is one audit action, not a state change.**
  `deliberationAuditInput` maps a `DeliberationRecord` to one
  `finding.deliberate` row with the actor, purpose, role and trust;
  `AuditService.recordDeliberation` appends it. The row never derives a finding
  state or carries raw source text.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/api-identity.test.ts tests/api-scan-integration.test.ts tests/triage/deliberation.test.ts
```

The audit rows are asserted through the HTTP tests, which read them back after a
create and after a denial.

## Owner

Department 8 — Enterprise readiness, which owns audit semantics. Department 5
owns the storage it writes to.

## Never

- Never record a request without a principal, and never invent one to fill the
  record.
- Never write an audit action that no route emits; the vocabulary is small on
  purpose.
- Never reorder or rewrite chain rows to make verification pass.
- Never put a secret, a token or a finding's evidence text into `details`.
