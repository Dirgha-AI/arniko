# 0016. A served scan reports what it examined, in a field that can be null

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/api/`, `src/operator/`, `src/orchestrator.ts`, `deploy/operator/`
- **Decision owner:** Arniko (delivery)

## Context

Two surfaces now report the outcome of a scan to something other than a person at
a terminal: the HTTP history route and the `ArnikoScan` status field. Both are read
by software that sums fields and renders them. In both, the obvious shape is a
count: `findings: 0` next to a scan that finished.

That shape is the defect class this product exists to remove. A scan whose
scanners all failed to start produces zero findings, and so does a scan of a clean
tree. Written as the same `0`, the two are indistinguishable to every consumer
downstream, and the difference between "this target is clean" and "nothing ran" is
the whole product.

## Decision

A finding count is reported **only** by a run that examined something. Everywhere
else the field is `null`, and a boolean beside it says why.

- In the scan history, `findings` is null and `nothingAnalysed` is true when no
  scanner completed and no finding exists.
- In an `ArnikoScan` status, `lastRun.findings` is null in the same case, and the
  `ScanSucceeded` condition carries `reason: NothingAnalysed`.
- "Examined nothing" is `checkedNothing` from `src/cliOutcome.ts` **and** no
  findings. A record whose scanner reports were lost keeps the findings it has.
- The vocabulary is closed: `ScanRunning`, `ScanCompleted`, `ScanFailed`,
  `NothingAnalysed`, `InvalidSpec`, `Interrupted`. There is no field named
  `clean`, and no `Succeeded` phase with an absent analysis behind it.
- A schedule the operator cannot fire is refused at parse time with the horizon
  named. An accepted schedule that never runs is the same defect in a slower form.

## Consequences

- A client that renders null as zero reverses the product's one claim. The
  documentation says so in `docs/server.md`, and the CRD schema marks the field
  nullable with that sentence attached.
- A consumer must branch on two fields to know whether a target was examined. That
  is one branch more than a count alone, and it is the branch that carries the
  meaning.
- A run that fails after some scanners reported keeps its findings under a
  `Failed` phase, marked `partial`. Hiding them would be a second kind of
  dishonesty, in the other direction.
- Reversal: if a consumer can be shown to need one field that answers both
  questions, that field has to distinguish the two states by value, not by
  absence. Nothing has asked for that.
