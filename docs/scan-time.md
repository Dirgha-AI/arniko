# Scan time, and what sets it

A scan's wall clock is the sum of three things, and only one of them is Arniko's
to decide:

1. **The scan's fixed cost** — node boot, loading the modules a scan needs,
   compiling the contract schema, assembling the document. On a 104-file tree
   this is about 0.15 s.
2. **The code graph**, when it runs. A cold index of that tree is about 0.18 s;
   a repeat scan reparses nothing and takes about 0.04 s, because indexing is
   incremental per file SHA.
3. **The scanners**, and this is nearly all of it.

## Set `ARNIKO_STAGES=1` to see where the time went

```bash
ARNIKO_STAGES=1 arniko scan --target ./repo
```

That prints a table to stderr — startup, scanner execution, graph reachability,
aggregation, output — with the scanners' own durations above it. `--format json`
still writes one parseable document to stdout; the table is not in it.

## A scan is as fast as its slowest scanner

`--all` runs every registered scanner this deployment may run, and its wall
clock is set by whichever of them is slowest on the tree. Measured on a
104-file corpus, one cloud box, 2 vCPU:

| scanner | own time on that corpus |
|---|---|
| checkov 3.4.8 | 9–11 s |
| bearer 2.1.3 | 8.4 s |
| trivy 0.76.2 | 2.4 s |
| opengrep 2.0.0 with five registry rulesets | 2.0 s |
| opengrep 2.0.0 with three local rule files | 0.4 s |
| bandit 1.9.4 | 0.4 s |

Neither `arniko` nor `opengrep` sets checkov's 11 s. Raising scanner concurrency does not help either. The slow scanners are CPU-bound,
and on two
vCPUs `--all` measured 9.96 s at concurrency 3, 8.91 s at 6 and 10.66 s at 10.
Running two CPU-bound scanners side by side on two cores makes each slower.

So when `--all` takes eleven seconds, ten of them are one tool doing its own
work, and the honest lever is which scanners you asked for:

```bash
arniko scan --target ./repo                      # the default five
arniko scan --target ./repo --tools opengrep,trivy
```

## Registry rules are a network cost

The default opengrep rules are five registry references (`p/security-audit` and
four more). Resolving them adds roughly 1.6 s to every scan that uses them.
An air-gapped or repeat install that points `OPENGREP_RULES` at local rule files
skips that: the same tree scans in 0.4 s with the three local rule files under
`benchmark/rules/`.

## The probe is not the cost

Each CLI adapter asks its tool `--version` before running it, and that costs
100–130 ms per tool because these are interpreters. The probes for a scan start
together and each binary is probed once per process, so a scan pays one
interpreter start, not one per scanner per stage.

## What the budget test holds

`tests/performance/scan-budget.test.ts` fails a warm scan that regresses past its
budgets. Those budgets are 350 ms of startup, 120 ms of aggregation and 800 ms for
a whole scan on a fixture tree with in-process scanners. The numbers are about
Arniko's own work. Scanner time is measured here, not enforced here.

## Reusing work across scans

Per-file answers are cached by tool version, rule pack, configuration and file
content. A warm scan of an unchanged tree therefore runs the scanner on nothing,
and an edited file is the only one scanned again. `docs/scan-cache.md` describes
the key, the refusals and the measured budget.

