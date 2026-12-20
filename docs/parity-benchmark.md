# The parity benchmark

The parity benchmark answers one question with a command: does a configured
scanner detect each issue this corpus plants, and does the run ever call a
missed issue clean?

It is small on purpose. Ten cases, five planted and five clean controls, run in
seconds on a two-core host. The value is the pinning and the gate, not a
percentage.

## The corpus

`benchmark/parity/` holds the corpus. `manifest.json` lists every file under
`cases/` with its SHA-256, and the benchmark refuses to run when a listed file
changed, disappeared or was joined by an unlisted one.

Each case is one directory:

```
cases/<category>/<case>/
  case.json          the label: kind, scanners, planted issues
  tree/              the files the scanners read
  advisory/<eco>/    OSV records, when the case needs an advisory database
```

The five categories are `secret`, `vuln-package`, `sast`, `iac` and `container`.
A `planted` case names the issues it plants: a file, an optional line, and the
scanner's rule id. A `clean` case plants nothing, so any finding on it is a
false positive.

The fixtures are written for this corpus and carry no third-party data. The
advisory record follows the OSV schema and states public facts about a known
package issue in its own words.

## What the scorecard counts

Per category, and overall:

- **detected** and **missed**: planted issues with, and without, a matching
  finding from at least one configured scanner;
- **recall**: `detected / planted`;
- **false positives**: findings on clean controls;
- **precision**: `detected / (detected + false positives)`.

A finding matches a planted issue on three fields. The rule id must contain the
planted rule, case-insensitively. The file must agree when the issue names one.

The line must be within two of the planted line when it names one. The window is
documented because adapters differ on whether they report a sink or the call
above it.

Unmatched findings in planted trees are counted separately and are not false
positives. They may be real issues the corpus did not label.

## The 0 false-clean gate

The gate is one sentence: every planted issue is detected by at least one
configured scanner.

A scanner that is missing or failed is never treated as a clean tree. If the
only scanner responsible for a case did not run, its planted issues are missed
and the gate fails. The command exits 1 in that case, and the scorecard names
each missed issue with the reason.

This is why there is no mock mode. A replayed tool output would make the gate
green without proving anything about the tool.

## Determinism

The scorecard and raw artifacts hold no timestamps, durations, scan ids or
absolute paths. Two runs over the same corpus with the same tools write
identical files. The external SAST engine is the one input the host decides;
the scorecard records its status and rule pack digests rather than claiming it
is pinned.

## Run it

```sh
pnpm benchmark:parity
```

or `./scripts/parity-benchmark.sh` with the same arguments.

Output lands in `benchmark/parity/out/`:

- `SCORECARD.md` and `scorecard.json` - the same document in two forms;
- `raw/<category>/<case>/<scanner>.json` - one document per case and scanner.

Flags: `--corpus <dir>`, `--out <dir>`, `--quiet`, and `--write-manifest` to
re-pin the corpus after a fixture edit.

Exit codes: 0 the gate passed, 1 a planted issue was missed, 2 the corpus or its
manifest is unusable.

## Adding a case

1. Add `cases/<category>/<case>/tree/` and a `case.json` that names the planted
   issue and the scanner responsible for it.
2. Run `pnpm benchmark:parity --write-manifest`.
3. Run `pnpm benchmark:parity` and confirm the gate passes.
4. Run `pnpm vitest run tests/benchmark/parity.test.ts`.

## What it does not prove

`benchmark/parity/non-coverage.json` is the list, and every rendered scorecard
carries it. The short form: it is not an independent measurement. It compares
no other product.

It covers one package ecosystem and no image layers, and it judges neither
reachability nor database freshness. The OWASP suites in
[`benchmarks.md`](benchmarks.md) are the independent measurement.
