# `src/observability/` — logs, metrics, health, shutdown

## Purpose

What the process says about itself while it runs: one JSON object per line on
stderr, a bounded-cardinality Prometheus registry, a `/health` that reports what
it claims to, and a shutdown that drains instead of dropping work.

## Invariants

- **Logs are one JSON object per line on stderr.** Stdout belongs to the command;
  a log line in the middle of a SARIF document corrupts it.
- **A matched secret never reaches a log.** Fields named like credentials are
  replaced wholesale, string values are scanned for token shapes, and a finding's
  `evidence` field is always dropped.
- **Every line written while a request runs carries its request id**, kept when a
  well-formed `X-Request-Id` arrives and generated otherwise.
- **Metric cardinality is bounded.** Label values come from code — route
  patterns, fixed vocabularies — never from a scan id, a target path or a
  finding; past `MAX_SERIES` (64) combinations fold into one `other` series.
- **`/metrics` requires the bearer token whenever auth is on** and is open only
  when the process has no auth configured at all.
- **`/health` stays `200` while draining; `/ready` answers `503`.** A container
  runtime must not kill the drain it just asked for.
- **Shutdown refuses new scans with `503` + `Retry-After`**, finishes in-flight
  scans within the timeout, exits `0` — or `1` naming how many were abandoned.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/observability.test.ts tests/observability-shutdown.test.ts
```

## Owner

Department 5 — Platform and API.

## Never

- Never use `console.*` in the server, middleware, orchestrator or authenticator.
- Never add a metric label whose value can grow with traffic.
- Never log a header object, a body, or a finding's evidence without redaction.
- Never let a redaction rule depend on the caller remembering to opt in.
