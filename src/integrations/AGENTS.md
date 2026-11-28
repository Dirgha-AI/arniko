# `src/integrations/` — outbound systems

## Purpose

Four outbound integrations, only one of which the product calls today.

| File | What it does | Wired? |
|---|---|---|
| `siem.ts` | Hash-chained audit events and the SIEM connector (webhook, syslog, HMAC) | Yes — `src/audit/auditService.ts` uses `AuditLogger` |
| `alerts.ts` | Slack, PagerDuty and email alert channels | No — nothing imports it |
| `bucky-mesh.ts` | Bucky mesh integration | No — nothing imports it |
| `githubActions.ts` | GitHub Actions integration helpers | No — nothing imports it |

## Invariants

- **The audit chain is the only semantic contract here.** `previousHash` →
  `currentHash` per event, verifiable by recomputation; `auditService.ts` seeds
  the chain from the last persisted row so a restart keeps it intact.
- **A SIEM delivery failure does not lose the row.** The row is persisted first;
  the delivery outcome is logged.
- **No credential travels in a URL or a log line**; an HMAC signature is computed
  over the body with a key from the environment.
- **An unwired integration is not a supported channel**, and no document may say
  it is.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

The wired path is covered through `tests/api-identity.test.ts` and
`tests/api-scan-integration.test.ts`, which read audit rows back. `alerts.ts`,
`bucky-mesh.ts` and `githubActions.ts` have **no tests** and no caller; see
`docs/testing.md`.

## Owner

Department 5 — Platform and API.

## Never

- Never change the hash input for an event already in the chain.
- Never let an outbound call block an audited request; delivery is best-effort
  and its failure is logged.
- Never build on `alerts.ts`, `bucky-mesh.ts` or `githubActions.ts` without first
  wiring one and testing it through its caller. Wire or delete — that is the
  department rule.
