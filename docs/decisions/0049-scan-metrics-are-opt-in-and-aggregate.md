# 0049. Scan metrics are opt-in, aggregate and independently failing

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/cli/metrics.ts`, `src/cli.ts`, `docs/metrics.md`, `tests/cli-metrics.test.ts`
- **Decision owner:** Department 7 — Release and distribution

## Context

A scan needs operational telemetry controls without turning a local security
analysis into implicit data export. Findings documents contain paths, finding
identities, excerpts and rule identifiers; forwarding that document would be a
different operation with a different privacy boundary. An unavailable metrics
receiver also must not turn a completed scan into a failed one, or a failed scan
into a pass.

## Decision

Metrics default to off. `--metrics on` enables them, `--metrics off` refuses to
send, and `--metrics auto` enables them only for registry rules confirmed
registry-authenticated with `ARNIKO_REGISTRY_AUTHENTICATED=1`, or an explicit
authenticated connected context supplied by a caller. Local and inline
rules never enable automatic delivery without that connected context.
An explicit CLI selection takes precedence over native and compatibility
environment settings. This CLI cannot authenticate to a hosted registry itself;
an environment flag is an explicit operator declaration, not a login discovery.

`src/cli/metrics.ts` builds a separate `arniko.metrics/1` allowlisted projection.
It contains aggregate counts, registered scanner feature ids, failure and warning
classes, and the count of distinct non-blank rule ids with findings. Unrecognized
`--tools` text is never a feature id. Per-language parsed counts
are emitted only when the analysis census partitions the selection exactly;
otherwise they are null. No source, paths, repository identity, finding identity,
rule id, rule-id digest, rule body or raw error is sent. A predictable private
rule id must not be correlatable through telemetry. No engine type is invented
when the scan configuration has no such selector.

Delivery requires an operator-configured HTTP or HTTPS endpoint. It is a bounded
POST with no redirects and no credentials in the URL. An optional token in
`ARNIKO_METRICS_TOKEN` becomes only the configured receiver's Bearer authorization
header, and is never projected or logged as an error. Missing endpoints,
unsuccessful responses and transport errors are named diagnostics and do not
change the scan result or exit code.

## Consequences

- The CLI can support metrics without enabling egress by default.
- A privacy review can inspect one projection rather than infer which parts of
  the findings document a generic serializer might forward.
- Language statistics can be incomplete without becoming fabricated precision.
- This build has no hosted CLI login; adding one must supply the authenticated
  context explicitly rather than treating API-server credentials as a login.
- Compatibility is behavioral at the selector, not a byte-compatible telemetry
  claim about another product's backend.

## What would reverse this

A separately reviewed, explicitly requested connected findings-upload feature
could carry identifiers and findings. It would be a different operation and
would not change the aggregate metrics projection.
