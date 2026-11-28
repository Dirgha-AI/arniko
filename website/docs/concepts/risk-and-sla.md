---
title: Risk and SLA classes
sidebar_position: 5
---

# Risk and SLA classes

A finding is not worth a fixed number of points because of its severity. A
medium finding in code nothing can reach is a different problem from a medium
finding on an internet-facing endpoint. Arniko scores the difference and shows
its work.

## The product

```text
risk = base × reachability × exposure × exploitability × asset value
```

| Factor | Values | Measured from |
|---|---|---|
| Base | 9.5 critical, 7.5 high, 5.5 medium, 2.5 low, 0.5 info | The scanner's severity, or a parsed CVSS v3 score |
| Reachability | 1.0 exploitable, 0.8 reachable, 0.4 present, 0.1 unreachable | The code graph, or a proof record |
| Exposure | 1.0 internet, 0.7 authenticated, 0.4 internal, 0.1 unexposed | Kubernetes, compose and Dockerfile manifests |
| Exploitability | 1.0 KEV, 0.8 EPSS, 0.5 public exploit, 0.3 none known | An exploit feed, when one is configured |
| Asset value | 1.0 production, 0.4 staging, 0.1 scratch | Declared by the operator |

Every factor carries a provenance: `measured`, `configured` or `assumed`. A
factor nobody measured is 0.5, the midpoint. Uncertainty must not read as safety,
and an assumption must not read as a measurement.

A measured factor is never zero, because a zero product cannot be decomposed back
into the factor that zeroed it. `unreachable` and "no deployment found" are priced
at 0.1, not 0.

A scored finding is never reported at zero. The scan result carries the factors,
their provenance and their evidence, so a reader can see why a finding is P1 and
not P0.

## Exposure

`arniko context` measures exposure from the manifests in the repository, so it
needs no cloud credentials and no cluster access.

```bash
arniko context --target .
arniko context --target . --format json --findings scan.json
```

Two rules are worth knowing.

- **A file no manifest claims scores 0.5, not 0.1.** From inside the tree, "no
  deployment found here" and "deployed somewhere else" look identical, and a low
  number would read as safety.
- **An authentication gate is evidence, not absolution.** A public Ingress with an
  auth annotation is still 1.0. The strength of the gate is recorded beside the
  factor so a reader can judge it. A mesh sidecar in permissive mode is not an
  authentication boundary and changes no factor.

## The scan score

Finding risks combine as a union:

```text
score = 100 × (1 − Π(1 − rᵢ / 10))
```

The score rises with both severity and count and never exceeds 100. It orders
scans against each other. It is not a CVSS equivalence.

## SLA classes

A class is not a priority word. It answers one question: how soon does someone
have to look at this?

| Class | Condition | Triage | Remediation (advisory) |
|---|---|---|---|
| P0 | Exploitable, internet-facing, in production | 4 hours | 7 days |
| P1 | Reachable and internet-facing | 24 hours | 30 days |
| P2 | Reachable, or present with a high base score | 5 days | 90 days |
| P3 | Present with an unknown path, or a medium base score | 30 days | 180 days |
| P4 | Unreachable, no deployment found, or informational | None | None |
| excluded | Excluded by a rule | None | None |

Triage is a commitment Arniko can keep, because triage is under its control. The
remediation window is advisory, because the fix happens in someone else's code.

Both the class and the severity are reported. Severity says how bad the weakness
is. The class says how soon it needs attention given where the code sits.

## The document carries the score, not the factors

The `arniko.findings/2` document is the judgement view. It carries `risk.score`,
`risk.level` and the counts. The five factors, their provenance and their
evidence stay on the scan result the API returns, because the contract describes
reach and the scoring model describes urgency.

## The caveat that belongs on this page

The aggregate is an ordering aid. It is only as good as the context supplied. A
repository with no deployment manifests gets 0.5 for exposure on every finding,
and the score says `uncertain` when nothing was measured. Treat the order as the
useful part and the number as a summary of it.
