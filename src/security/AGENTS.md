# `src/security/` — controls that are not scanners

## Purpose

Three separate controls live here and only one of them is wired.

| File | What it is | Wired? |
|---|---|---|
| `sif.ts` | Semantic Intent Firewall: LLM-based intent classification for agent actions | No — no production importer; `tests/security/sif.test.ts` drives it directly |
| `dast-authorization.ts` | DAST authorization helpers | No — nothing imports it |
| `tool-attestation.ts` | Tool attestation helpers | No — nothing imports it |

The Lokahi WASM gate, which this directory's name suggests, lives in
`src/middleware/`.

## Invariants

- **An unwired module is not a feature.** It does not appear in the README's
  capability list, it is not counted in coverage floors, and no release note may
  claim it works.
- **A detector that classifies intent records its confidence and its reason**,
  and a low-confidence classification never blocks silently.
- **Ownership verification does not become an SSRF probe.** DAST ownership
  checks reject localhost and private addresses, cap the homepage fetch, follow
  no redirect, check the status and require an exact non-empty TXT marker.
- **Nothing here may claim a security guarantee.** These are heuristics against
  prompt-shaped input, and they are described as such.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/security
```

`sif.test.ts` covers the intent firewall's classification and alerting.
`lokahi-gate.test.ts` covers the middleware's gate.

## Owner

Department 8 — Enterprise readiness.

## Never

- Never describe `sif.ts` as protecting the product while nothing calls it; the
  defect register records it as unwired.
- Never add a fourth unwired control. Either wire it to a caller and test it
  through that caller, or delete it — department rule, `docs/ownership.md`.
- Never let a heuristic block a request without a recorded reason.
