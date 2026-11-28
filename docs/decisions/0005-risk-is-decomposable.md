# 0005. Risk is decomposable and never a bare number

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/scoring/`, `src/contract/`, `docs/risk-model.md`
- **Decision owner:** Department 6 — Corpus and benchmark

## Context

The scan score used to sum severity weights. That made a medium finding in code
nothing can reach identical to a medium finding on an internet-facing endpoint.
It also put a scan with no context at all in the fifties.

A single number cannot be audited. A reader cannot tell which input produced it,
and a change to any input moves it invisibly. The risk model also has to survive
the case where nobody measured a factor, which is the normal case for a first
scan.

## Decision

Risk is the product of five factors: base × reachability × exposure ×
exploitability × asset value. Every finding carries each factor with its value,
its provenance (`measured` | `configured` | `assumed`) and its evidence. An
assumed factor is **0.5**, the midpoint. Uncertainty must not read as safety, and
an assumption must not read as a measurement.

A measured factor is never 0. An unreachable route, and a service that is
deployed with no described network path, are priced at 0.1. A zero product cannot
be decomposed back into the factor that zeroed it.

A file no manifest claims is a different case. It is `unknown` at 0.5, since
absence of evidence is not evidence of absence. The scan score is a union,
`100 × (1 − Π(1 − rᵢ/10))`, so it rises with severity and count and never
exceeds 100.

## Consequences

- A finding with no context scores in the low teens rather than the fifties,
  because four unknown factors at 0.5 is the honest answer.
- Supplying context — `metadata.risk`, a deployment descriptor, a reachability
  provider — is what moves a score, and that is visible in the factors.
- The score orders scans; it is not a CVSS equivalence, and no document may call
  it one.
- Changing the formula needs a decision record, because published benchmark
  numbers become incomparable with the previous release.

## What would reverse this

A published, validated risk model with a calibration set that makes a single
number auditable. Even then the provenance record stays; a bare number would
still be a failure.
