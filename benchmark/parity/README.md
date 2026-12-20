# The parity benchmark

A small, pinned corpus with planted issues and a clean control in each category.
One command runs it through Arniko's scanners and scores it into a public
scorecard.

The point is the gate, not the percentage. Every planted issue must be detected
by at least one configured scanner.

A case reported clean because a scanner was missing, failed or said nothing is
a *false clean*, and the gate fails on it. The scorecard counts a scanner that
did not run as a gap in the run. It never counts one as a detector that found
nothing.

## Layout

```
benchmark/parity/
  manifest.json        every file under cases/ with its SHA-256
  non-coverage.json    what the benchmark explicitly does not prove
  cases/<category>/<case>/
    case.json          the label: kind, scanners, planted issues
    tree/              the tree the scanners read
    advisory/<eco>/    OSV records, when the case needs an advisory database
```

The five categories are `secret`, `vuln-package`, `sast`, `iac` and
`container`. A `case.json` looks like this:

```json
{
  "id": "js-command-injection",
  "category": "sast",
  "kind": "planted",
  "scanners": ["opengrep"],
  "planted": [
    { "id": "request-to-shell", "file": "app.js", "line": 5, "rule": "arniko.command-injection.javascript" }
  ]
}
```

A `clean` case plants nothing, so any finding on its tree is a false positive.
`rule` matches as a case-insensitive substring of the scanner's rule id. `file`
must exist in the tree. `line` matches within two lines.

## Run it

```sh
pnpm benchmark:parity          # or ./scripts/parity-benchmark.sh
```

It writes `out/SCORECARD.md`, `out/scorecard.json` and one raw JSON document per
case and scanner under `out/raw/`. Exit code 0 means the gate passed. Exit 1
means a planted issue was missed. Exit 2 means the corpus or its manifest is
unusable.

`--write-manifest` re-pins the corpus after a fixture edit. `--corpus` and
`--out` point the command elsewhere, which is how the tests run it on a copy.

## Determinism

The scorecard and raw artifacts hold no timestamps, durations, scan ids or
absolute paths. Two runs over the same corpus with the same tools therefore
produce identical files. The external engine's version can still change a cell
between hosts. The scorecard records its status and rule pack digests rather
than pretending it is pinned.

## What it does not prove

See `non-coverage.json`, rendered at the bottom of every scorecard, and
[`docs/parity-benchmark.md`](../../docs/parity-benchmark.md).
