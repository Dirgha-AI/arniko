# `src/context/` — deployment exposure from manifests

## Purpose

Answer one question about a finding: is the code it lives in reachable from the
internet, from the cluster, or from nowhere? Measured from files in the tree —
Kubernetes manifests, docker-compose files, Dockerfiles — so it needs no cloud
credentials and no cluster access.

## Invariants

- **Two absences, two values.** A file no manifest claims is `unknown` at **0.5**,
  because "no deployment found here" and "deployed outside this repository" look
  identical from inside the tree and a low number would read as safety. A service
  that *is* deployed with no described network path is measured at **0.1**, and
  `EXPOSURE_SCALE.deployedNotReachable` is named for that case alone.
- **An authentication gate is evidence, not absolution.** A public Ingress with
  an auth annotation is still 1.0; the gate's strength (`user`, `policy`,
  `transport`) is recorded beside the factor so a reader can judge it.
- **A mesh sidecar is not an authentication boundary.** Injection is reported
  under `mesh:` and changes no factor; only a PeerAuthentication in STRICT mode
  or an AuthorizationPolicy that selects the workload counts.
- **Every value states where it came from** — the manifest and the field, or the
  absence of one.
- **No network and no cluster access.** This module reads files.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/context
```

`kubernetes.test.ts`, `compose.test.ts`, `dockerfile.test.ts`,
`exposure.test.ts`, `topology.test.ts`, `render.test.ts`, `cli.test.ts`.
Coverage floor: **78% lines** for `src/context/**`, pinned from the CI-measured
figure.

## Owner

Department 6 — Corpus and benchmark, which owns the scoring that consumes this
factor. One number, one pipeline: the exposure scale and `src/scoring` share an
owner so a change cannot land on only one end.

## Never

- Never infer exposure from a filename, a framework name, or a route that no
  manifest publishes.
- Never treat an unparsed manifest as "internal" — it is unknown.
- Never raise the factor because a gate exists; the gate is recorded beside it.
- Never call a service closed when no manifest mentions it; that is `unknown`.
