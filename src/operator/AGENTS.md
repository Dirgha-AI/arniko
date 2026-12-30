# `src/operator/` — the Kubernetes operator

## Purpose

Watch `ArnikoScan` resources in one namespace, run each schedule they name, and
record what happened in the resource's status.

The status is the product. A cluster author reads `PHASE`, `ANALYSED` and
`FINDINGS` from `kubectl get ascan`, and those three columns have to mean what
they say: a run that examined nothing is `Failed`, and its findings field is
absent rather than zero.

## Invariants

- **A run that examined nothing is not a result.** `src/operator/outcome.ts` refuses
  `Succeeded` when no scanner completed and no finding exists, and writes
  `findings: null`. A zero in that field would read as a clean target
  (`tests/operator/outcome.test.ts`).
- **The rule is imported, never restated.** `checkedNothing` from `src/cliOutcome.ts`
  is the definition, joined with "no finding exists" so a record whose scanner
  reports were lost keeps its findings (`src/operator/outcome.ts`).
- **A spec that cannot be honoured is refused with its reason.** `InvalidSpec` goes
  onto the resource; nothing is scanned under a default target
  (`src/operator/crd.ts`, `tests/operator/crd.test.ts`).
- **A schedule that never fires is rejected at parse time.** `0 0 30 2 *` is refused
  with the horizon named, not accepted and left silent
  (`src/operator/schedule.ts`, `tests/operator/schedule.test.ts`).
- **Every API failure throws.** A 403, a body that is not JSON, a list without
  `items`, and a refused socket all raise. An empty list is never assumed, because
  an empty list is what a healthy operator reports
  (`src/operator/client.ts`, `tests/operator/client.test.ts`).
- **Nothing is claimed that was not written.** The `Running` patch lands before the
  scanners start, and a run whose status cannot be recorded is not started
  (`src/operator/operator.ts`, `tests/operator/operator.test.ts`).
- **A run left `Running` by a dead process becomes `Failed` with `Interrupted`.**
  Silence there reads as a scan still in progress, forever (`src/operator/operator.ts`).
- **The CRD and the code share one vocabulary.** Target types, phases and condition
  types are compared against the manifest by a test, because a schema that rejects
  the operator's own patch fails at runtime and looks like a broken operator
  (`tests/operator/manifests.test.ts`).
- **The RBAC and the probe agree.** The startup check lists the resource it is
  granted read on. A cluster-scoped probe would be refused by the namespaced Role
  these manifests grant, so a correct install would refuse to start.
- **A probe checks the API and runs no scan.** `--check` makes the startup
  identity call and exits, so a probe never starts a reconcile pass
  (`src/operator/cli.ts`, `tests/operator/cli.test.ts`). The Deployment's probes
  name the namespace the operator watches, and the pod keeps its token while the
  default mount is off (`deploy/operator/deployment.yaml`,
  `tests/operator/manifests.test.ts`).

## Tests

```bash
pnpm vitest run tests/operator
```

The loop is tested against a fake client and a fake scanner, so every assertion is
on the patch a cluster would receive. Nothing here needs a cluster.

## Owner

Department 5 — Platform and API.

## Never

- Never write `Succeeded` for a run whose scanners all failed or skipped.
- Never write a findings total that was not counted from findings the run produced.
- Never patch a status the operator did not compute, including on a suspended
  resource.
- Never add a field to `status` that a human cannot act on.
