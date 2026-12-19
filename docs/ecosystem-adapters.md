# Ecosystem adapters

Arniko drives external scanners as separate processes. It links none of them,
and it bundles none of their code.

This page is the contract for the ecosystem-breadth adapter set. It says what
each adapter reads, the licence it carries, and what a run reports when the
tool is not there.

## The rule every adapter follows

- **Absent is `skipped`, with a reason.** The reason names the binary and the
  version probe. An absent tool is never `completed` with zero findings.
- **Malformed is `failed`.** Empty output, unparseable output, a wrong-shaped
  document and a lost report are four different failures. None is an empty
  finding list.
- **A non-zero exit because it found something is a report.** Each tool's exit
  codes are declared in `src/scanners/signals.ts`. An adapter never decides
  that for itself.
- **No shell.** Every argument is one argv entry. The target path is never
  joined into a command string.
- **Bounded.** Each adapter has a deadline and a cap on combined output. A tool
  that runs long or writes too much is stopped and reported `failed`.

## The set

| Tool id | Reads | Report parsed | Licence (SPDX) | Hosted use | Opt-in | Install |
|---|---|---|---|---|---|---|
| `opengrep` | source | JSON (`results[]`) | LGPL-2.1-only | runs (process boundary) | no | <https://github.com/opengrep/opengrep#installation> |
| `bandit` | Python source | JSON (`results[]`, `errors[]`) | Apache-2.0 | runs | no | <https://bandit.readthedocs.io/en/latest/start.html> |
| `gosec` | Go source | JSON (`Issues[]`) | Apache-2.0 | runs | no | <https://github.com/securego/gosec#installation> |
| `detekt` | Kotlin source | SARIF file | Apache-2.0 | runs | no | <https://detekt.dev/docs/gettingstarted/cli/> |
| `spotbugs` | JVM bytecode | XML file (`BugInstance`) | LGPL-2.1-only | runs (process boundary) | no | <https://spotbugs.readthedocs.io/en/latest/installing.html> |
| `grype` | images, directories, SBOMs | JSON (`matches[]`) | Apache-2.0 | runs | no | <https://github.com/anchore/grype#installation> |
| `osv-scanner` | lockfiles, SBOMs | JSON (`results[]`) | Apache-2.0 | runs | no | <https://google.github.io/osv-scanner/installation/> |
| `syft` | images, directories | CycloneDX JSON | Apache-2.0 | runs | no | <https://github.com/anchore/syft#installation> |
| `scorecard` | repository posture | JSON (`checks[]`) | Apache-2.0 | runs | no | <https://github.com/ossf/scorecard#installation> |
| `codeql` | source (database build) | SARIF file | `LicenseRef-GitHub-CodeQL-Terms` | **not hosted** | **yes** | <https://codeql.github.com/docs/codeql-cli/> |

A `syft` finding is an inventory row, not a defect. Its severity is `info` and
its category is `sbom-component`. An SBOM states presence, and calling that a
vulnerability would invert the product's claim.

A `scorecard` check below 10 becomes a finding. A check scored `-1` was not
measured, so it becomes an `info` finding with an `unanalysed` reference. A
missing answer stays visible instead of absent from the report.

## Licences, and why nothing is bundled

Every tool above is installed by the operator and invoked in its own process.
Arniko ships no scanner binary, no engine code and no rule set from them.
`NOTICE` records each licence and its position on hosted use. The registry in
`src/scanners/index.ts` carries the same licence as a field the deployment gate
reads.

- **CodeQL** is opt-in. It never runs by default, and `--all` leaves it out.
  Its terms restrict analysis to open-source codebases, and to GitHub-hosted
  code or a paid GitHub Advanced Security plan. They also forbid offering the
  CLI as a hosted solution. Arniko cannot verify those conditions. The operator
  names it explicitly and owns that decision, and `ARNIKO_DEPLOYMENT=hosted`
  refuses it.
- **SpotBugs** and **Opengrep** are LGPL-2.1. Each runs as a separate process,
  so hosting needs no relinking. Redistributing either binary would carry the
  LGPL and a source offer, and Arniko redistributes neither.
- **Detekt** is Apache-2.0. Its distribution bundles Trove4J (LGPL-2.1) inside
  the jar. Arniko invokes detekt as a separate process and redistributes
  nothing, so that dependency stays inside the tool's own distribution.
- **TruffleHog** (AGPL-3.0) and **Bearer** (Elastic-2.0) are outside this set
  but follow the same registry gate. See `NOTICE`.

## Tests

```bash
pnpm vitest run tests/scanners/ecosystem-adapters.test.ts
```

The fixtures under `tests/fixtures/documentation/` are hand-written from each
tool's published output format. They were not captured from a run. The test
file says so per case: it proves the spawn, the parse and the mapping, and it
does not claim a live binary was exercised. A real binary, when the host has
one, gets a smoke test that skips with its reason when it does not.
