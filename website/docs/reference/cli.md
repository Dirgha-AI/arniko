---
title: CLI
sidebar_position: 4
---

# Command reference

The CLI is `arniko`, built to `dist/cli.js`. It needs no database and no
configuration file.

```bash
node dist/cli.js <command> [options]
```

| Command | Purpose |
|---|---|
| `scan` | Run scanners against a target |
| `ci` | Scan both sides of a pull request, diff the findings, gate, and print the comment |
| `cost` | Preview CPU seconds and model tokens before a scan |
| `verify` | Run an executable check for one finding and print the proof record |
| `benchmark` | Score the labelled corpus: recall, precision, false negatives |
| `loop` | Compare two scan documents: state transitions and proposed tasks |
| `sbom` | Write a CycloneDX 1.5 SBOM for the project's dependencies |
| `context` | Measure how exposed each deployed service is |
| `graph` | Build the code graph, then trace or classify findings |
| `mcp` | Serve Arniko's tools over MCP on stdin and stdout |
| `shield` | Check one input string, or print shield metrics |
| `dashboard` | Start the HTTP API and dashboard |

## `scan`

```bash
arniko scan --target . --tools opengrep,betterleaks --format table
arniko scan --all --target . --output results.json
arniko scan --target . --no-graph
```

| Option | Effect |
|---|---|
| `--tools <list>` | Comma-separated scanner names. Defaults to `opengrep, trufflehog, trivy, indirect-injection, agentic-security` |
| `--target <path>` | Directory to scan. Defaults to `.` |
| `--format <type>` | `table`, `json` or `sarif`. Defaults to `table` |
| `--output, -o <file>` | Write to a file instead of stdout |
| `--all` | Every registered scanner except the ones whose licence needs a condition you confirm |
| `--graph` | Analyse reachability. On by default where an index can be built |
| `--no-graph` | Report scanner output only; nothing is called unreachable |
| `--prove` | Run an executed check on findings whose value path the graph proved, so a proven one carries `exploitable` instead of `reachable`. Off by default |
| `--prove-limit <n>` | Attempt at most this many proofs. Defaults to 5 |
| `--prove-timeout <s>` | Wall-clock limit per proof run. Defaults to 60 |
| `--graph-index <dir>` | Where the graph index lives. Defaults to an index `graph build` wrote in the target, else a per-target directory under the user cache |

With `--format json` or `--format sarif`, stdout carries the document and nothing
else. Progress and the scanner summary go to stderr, so the output pipes.

Exit 0 when the scan completed with no critical finding. Exit 1 when a critical
finding was reported, or when no scanner completed.

## `ci`

```bash
arniko ci --base origin/main --head HEAD --sarif arniko.sarif \
  --summary arniko-ci.json -o comment.md
```

Scans the base commit and the head commit, diffs the findings, applies the gate
policy, and writes the pull request comment to stdout or to `--output`.

| Option | Effect |
|---|---|
| `--base <ref\|dir>` | What the change starts from: a commit, tag or branch, or a directory compared as a tree. Required |
| `--head <ref\|dir>` | What is under test: a ref, or a directory. Required |
| `--target <path>` | Directory of the git repository refs resolve in. Defaults to `.` |
| `--fail-on <policy>` | States that fail the build, each with an optional severity floor: `exploitable:critical,reachable:critical`. A bare state means any severity. `none` reports without gating. Defaults to `reachable:critical` |
| `--scope <diff\|head>` | Judge the diff, or every finding at the head. Defaults to the diff |
| `--policy <file>` | Post-scan rules. A file inside the repository is read from each side's own commit, so a rule this branch adds is a visible policy change |
| `--sarif <file>` | SARIF for the head scan, as code-scanning input |
| `--summary <file>` | The machine-readable summary, `arniko.ci/2` |
| `--only-introduced` | Show only what the change introduced, plus the findings whose base run never read them |
| `--output, -o <file>` | The comment, instead of stdout |

A policy that suppresses a finding keeps it as `not_applicable` rather than
deleting it, so a suppression can never be mistaken for a fix.

## `benchmark`

```bash
arniko benchmark --output benchmark/results.json --report docs/benchmark-report.md
```

Runs the labelled corpus and reports recall, precision, false negatives and the
`unknown` rate per scanner and for the product.

| Option | Effect |
|---|---|
| `--corpus <dir>` | Corpus root. Defaults to `benchmark/corpus` |
| `--rules <dir>` | Opengrep rule pack. Defaults to `<corpus>/../rules` |
| `--output <file>` | Write the results JSON |
| `--report <file>` | Write the markdown report |
| `--baseline <file>` | Exit 1 if a case an earlier run caught is now missed |
| `--only <list>` | Only these categories, comma-separated |
| `--jobs <n>` | Trees scanned at once. Defaults to 2 |
| `--no-graph` | Score scanner output alone |

The committed report names its corpus hash, its engine version and its date, and
it publishes its misses by case name.

## `loop`

```bash
arniko loop report --base before.json --head after.json --format json --out loop.json
arniko loop verify --journal chain.json
```

Compares two scan documents: which findings changed state, the counts either
side, and the tasks the difference implies. It reads documents that already
exist, so it costs no scan.

| Option | Effect |
|---|---|
| `--base`, `--head` | The two documents to compare, base first |
| `--repo` | Repository to ask whether a retired finding's file still exists |
| `--base-commit`, `--head-commit` | Commits the two documents describe, so a retirement can be classified as a fix or a deleted file |
| `--prefix <dir>` | Path from the repository root to the scan target, when they differ |
| `--journal <file>` | Append the report to a hash chain |
| `--format <table\|json>` | Output format. Defaults to table |
| `--out <file>` | Write the report to a file |

A report proposes; it never edits.

## `cost`

```bash
arniko cost --target .
arniko cost --target . --diff origin/main
arniko cost --all --token-price 3
```

Prints a range per scanner, built from a process start-up cost plus a per-1,000
line rate, plus the tokens a model-backed scanner sends. The rates are planning
constants calibrated from timed runs on one machine, and the output says so. It
is a budget, not a promise.

## `verify`

```bash
arniko verify --finding src/users.ts:12 --cwe CWE-89
arniko verify --finding src/db.ts:42 --cwe CWE-89 --graph-state unreachable
```

| Option | Effect |
|---|---|
| `--finding <file:line>` | The location to verify, relative to the project root |
| `--cwe <id>` | One of CWE-89, CWE-78, CWE-22, CWE-95 |
| `--graph-state <state>` | The graph's answer. `unreachable` refuses to spend a container |
| `--graph-reason <text>` | The sentence carried into the record for that state |

Exit 0 for `proven`, 1 for `not-reproducible`, 2 for `inconclusive`. The record
is the output. See [the proof layer](/concepts/proof).

## `sbom`

```bash
arniko sbom > bom.cdx.json
arniko sbom --target . --output sbom/
```

CycloneDX 1.5, built from `pnpm-lock.yaml`. Name, version and purl come from the
resolved package set. Hashes are the lockfile's `resolution.integrity` values,
decoded to hex. Licences are read from each installed package's own
`package.json`.

A licence that cannot be read is omitted and counted on stderr. Nothing is filled
in with a default.

## `context`

```bash
arniko context --target .
arniko context --target . --format json --findings scan.json
```

Reads Kubernetes manifests, compose files and Dockerfiles, and assigns each
service an exposure factor. [Risk and SLA classes](/concepts/risk-and-sla)
explains the bands.

## `graph`

```bash
arniko graph build [--target <dir>] [--db <path>] [--full]
arniko graph trace --finding <file:line> [--cwe CWE-78] [--db <path>]
arniko graph classify --findings <file> [--out <file>] [--db <path>]
arniko graph candidates --out <file>
arniko graph stats
```

`build` is incremental by default. `--bind unique` adds name-unique inference for
unresolved calls, and `--bindings <file>` reads proposed edges as data. Both are
described on [reachability](/concepts/reachability).

Graph commands need Node 22.5 or later, because the store is `node:sqlite`. On
Node 20 they exit with a message and every other command still works.

## `mcp`

Serves four read-only tools on stdin and stdout. Protocol messages are the only
thing on stdout; every log line goes to stderr. See the
[MCP page](/reference/mcp).

## `shield`

```bash
arniko shield --check "user input here"
arniko shield --metrics
```

A placeholder. `--check` runs a fixed list of sensitive words over the string,
and `--metrics` prints fixed counters rather than measurements. Neither reads
the Lokahi gate, and neither redacts anything.

The real check is the MCP tool `arniko_shield_check`, which loads the WASM
capability gate and replaces credentials in its answer. It is described on the
[MCP page](/reference/mcp).

## Global flags

| Flag | Effect |
|---|---|
| `--version, -v` | Print the version from the package manifest |
| `--help, -h` | Print the command list |

The version is read from the installed package, not from the working directory,
so a globally installed CLI reports itself rather than the project it is inside.
