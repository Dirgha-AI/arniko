# Output formats, exclusions and gates

Everything `arniko scan` writes is a projection of one document: the contract in
[`schema/findings-2.schema.json`](../schema/findings-2.schema.json). A format
cannot disagree with another format about a finding, because none of them reads
anything else.

## The formats

| `--format` | What a reader gets | Validated against |
|---|---|---|
| `table` | fixed-width rows for a terminal | the presentation contract, in code |
| `text` | a plain report: verdict, path and fix per finding | the presentation contract, in code |
| `json` | the contract document | `schema/findings-2.schema.json` |
| `sarif` | SARIF 2.1.0 | `schema/external/sarif-2.1.0.schema.json` (OASIS) |
| `junit` | JUnit XML: a finding is a failing test case | `schema/external/junit.xsd` |
| `gitlab` | a GitLab Code Quality array | GitLab's documented field list; no schema is published |
| `github` | `::error`/`::warning`/`::notice` workflow commands | GitHub's workflow-command grammar |
| `checkstyle` | Checkstyle XML for Jenkins and SonarQube | Checkstyle's documented format; no schema is published |
| `csv` | RFC 4180 rows, exclusions included | read back by a real CSV parser in the tests |

Aliases: `human` for `text`, `gitlab-code-quality` for `gitlab`,
`gh-annotations` for `github`, `junit-xml` for `junit`. An unknown name is a usage
error with exit code 2, not a quiet fall back to the table.

The third-party schemas are vendored under `schema/external/` with their source
URL and sha256 in [`sources.json`](../schema/external/sources.json), so validation
runs offline and a hand-edited schema fails a test. The JUnit check runs a real
XSD engine, which needs a JDK; set `ARNIKO_REQUIRE_SCHEMA_TOOLS=1` to make a
missing JDK a failure instead of a skip. CI sets it.

## The export bundle

`arniko export` takes a document `arniko scan --format json` wrote and produces
one ZIP. It scans nothing and adds no finding. The ZIP is the bundle
`src/exporters/bundle.ts` defines.

| Entry | What it holds | Who reads it |
|---|---|---|
| `findings.json` | canonical findings, merged across scanners by rule and location | a tool that needs the findings |
| `summary.json` | counts, scanner coverage and the completeness verdict | a dashboard or a reviewer |
| `manifest.json` | schema, product and scan identity, entry digests, counts | a consumer checking the archive |
| `postscripts.json` | post-script verdicts and evidence, when `--postscripts` was given | a reviewer checking what was verified |
| `reports/<id>.txt` | plain-text report attached to a finding | a person reading the analysis |
| `pocs/<id>.txt` | plain-text proof of concept attached to a finding | a person reproducing the issue |

The manifest is share-safe. It names the target kind and its digest, never the
path, and it carries no finding text.

### Post-scripts

A post-script is a declarative JSON document. It is **data, not code**: the only
step kinds are `mark`, `report` and `poc`, and a strict schema refuses `shell`,
`command`, `install`, `run`, `script` or any other field by name. Nothing in the
file is executed, and no package is installed.

```json
{
  "schema": "arniko.postscripts/1",
  "steps": [
    {
      "kind": "mark",
      "id": "sql-verified",
      "finding": "cfnd_0123456789abcdef",
      "verdict": "verified",
      "evidence": "the generated check failed as expected"
    },
    {
      "kind": "poc",
      "id": "sql-payload",
      "finding": "cfnd_0123456789abcdef",
      "title": "SQL injection payload",
      "text": "id' OR 1=1 --"
    }
  ]
}
```

- A step targets a `cfnd_` id the canonical findings already carry. It cannot
  invent a finding: an id absent from the bundle fails the step with
  `finding_not_in_bundle`.
- A `mark` verdict is `verified`, `refuted` or `inconclusive`, and carries
  evidence. It is **not** the finding's contract state. The record says
  `basis: declared-in-post-script`, because the export did not execute the check.
  `exploitable` still requires an executed check under `src/verify/`; a
  post-script cannot produce it (ADR-0030).
- `report` and `poc` text is attacker-influenced. It is stored as inert UTF-8
  under `reports/` and `pocs/`, with a header and a manifest label saying
  `attacker-influenced`. It is never parsed as a script and never run.
- A step id is a short lowercase slug and becomes the entry name; no path from
  the file reaches the archive.
- A failed step makes the bundle partial and exits 1. A `refuted` or
  `inconclusive` verdict is an outcome, not a failure: the bundle can still be
  complete.

`--check` reads the written archive back. It compares every finding figure with
`findings.json`, every scanner and coverage figure with the document the archive
was built from, and each declared size and sha256 with the stored bytes. When the
post-script document is still available it also re-derives `postscripts.json`
and every `reports/` and `pocs/` entry from the document. A library caller that
does not hold the document still gets the checks its own entries can support.

A failed check names the entry or figure, exits 1 and calls the archive
unverified. It does not repair the file.

Completeness comes from evidence. A bundle is complete only when the scan
completed, every requested scanner completed and every post-script step
completed. A skipped scanner, a failed scanner, a failed code analysis or a
failed post-script makes the bundle partial, and `partialReasons` names each
one. The command writes a partial archive and exits 1; ADR-0029 records why it
does not withhold the artifact.

```bash
arniko scan --format json --output scan.json
arniko export scan.json --out bundle.zip --postscripts postscripts.json --check
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | the bundle is complete, and `--check` passed when it was asked |
| 1 | the document or post-script is invalid, a post-script step failed, or the scan is partial; a partial archive is still written and marked |
| 2 | the command line is unusable, and nothing was written |

## What a format does with an excluded finding

An excluded finding never leaves the document. How each format says so:

- **SARIF** — a `suppressions` entry with the rule, the date and the reason.
  GitHub code scanning shows the alert as dismissed rather than open.
- **JUnit** — a `<skipped>` case with the reason in its message.
- **CSV** — `suppressed=true` plus the kind, source, reason, date and expiry.
- **Checkstyle and GitLab** — the row stays with the lowest non-gating severity
  (`info`) and the reason in the message or description.
- **GitHub annotations** — a `::notice` instead of `::error`.
- **table and text** — an `EXCLUDED` column, and an `Excluded` section with the
  rule and the date.

SARIF also carries `properties.compliance` on each result, and on a rule when
every finding under it agrees. Six keys, one per framework: `soc2`, `iso27001`,
`pci-dss`, `nis2`, `iec62443`, `nist800-53`. The key is absent when no entry
matches the finding, and `arniko compliance` lists those findings as unmapped.

## Baselines

A baseline is a file of findings a person has accepted. An entry carries a
reason, an acceptance date, and optionally an expiry:

```bash
# accept this run's findings, recording why and when
arniko scan --write-baseline accepted.json --baseline-reason "legacy admin path, ticket SEC-431"

# later runs exclude them and say so
arniko scan --baseline accepted.json --fail-on-new
```

```json
{
  "schema": "arniko.baseline/1",
  "target": "/srv/app",
  "createdAt": "2026-11-24T10:00:00.000Z",
  "entries": [
    {
      "scanner": "opengrep",
      "rule": "javascript.lang.security.audit.path-traversal",
      "file": "src/files.ts",
      "line": 20,
      "title": "Path traversal",
      "reason": "the parameter is validated by the router",
      "acceptedBy": null,
      "acceptedAt": "2026-11-24T10:00:00.000Z",
      "expires": "2027-02-01T00:00:00.000Z"
    }
  ]
}
```

An entry matches on scanner, rule, file and title, not on the line. Editing code
above a finding does not silently un-suppress it, and the line number in the file
is there for a human.

Nothing is applied quietly. Three kinds of entry are recorded in `suppressions.ignored` with a sentence.
One has an expiry that has passed, one has no reason or no date, and one matches no
finding in this run. The coverage line counts them.

## Three ways a finding leaves the actionable set

They are different decisions and the document keeps them apart:

- **A policy rule** (`--policy`) says the finding is out of scope for this
  repository. The scan records it as `not_applicable` with the rule that excluded
  it, and `policy` counts what the rules did (ADR-0012).
- **A baseline entry or an `arniko:ignore` comment** says a person accepted this
  finding. The state does not change: the finding keeps what the analysis said
  about it and gains a `suppression` record with the reason and the date.
- **A VEX statement** says the claim is false for this product. It changes the
  state to `not_applicable` and records the statement, because a refuted claim is
  not an accepted one.

None of the three removes the finding from `findings`. A reader adding the
document up always gets the number that were found.

## Comments in the source

```ts
// arniko:ignore-next-line -- this fixture key never leaves the test
const key = 'AKIAIOSFODNN7EXAMPLE';

const password = 'test-only'; // arniko:ignore -- the test database
```

The directive is read from the finding's own line (`arniko:ignore`) or the line
above (`arniko:ignore-next-line`), from inside a comment, and it must carry a
reason after `--`. A directive with no reason excludes nothing and is reported.
`--no-inline` ignores every comment.

## VEX in and out

`--vex <file>` reads a VEX document and refutes the findings it covers. Three
shapes are accepted: OpenVEX, CycloneDX VEX, and the CSAF 2.0 attestation
Arniko signs. A full CSAF advisory is refused, because its statements are keyed by
product ids that only `product_tree` resolves. Applying one to the wrong
product marks a real finding as not affected.

Only a `not_affected` statement excludes anything, and only for a finding whose
state still rests on the scanner (`present`) or on an unfinished analysis
(`unknown`). A statement that contradicts a recorded path or executable proof does
not win. It is recorded as a disagreement, because the graph's path is stronger
evidence than an assertion about a product. `--vex-product <purl>` is the product
the statements must name; a statement that names other products does not apply.

`--emit-vex <file>` writes OpenVEX 0.2.0 for everything this run found. The six
states become statements an auditor can read:

| state | VEX status | why |
|---|---|---|
| `exploitable` | `affected` | a proof ran |
| `reachable` | `affected` | a path from an entry point reaches the sink |
| `present` | `affected` | reported, and nothing refuted it |
| `unknown` | `under_investigation` | the analysis did not finish |
| `unreachable` | `not_affected` | justification `vulnerable_code_not_in_execute_path` |
| `not_applicable` | `not_affected` | the excluding rule is named in the statement |

The emitted document is validated against `schema/external/openvex-0.2.0.schema.json`.
A run with no findings writes nothing and says so: a VEX document that asserts
nothing is worse than no document. The product the statements name is
`--vex-product` when given, else the target's own `package.json`, else the target
as a `file://` IRI.

## Gates and exit codes

| flag | meaning |
|---|---|
| `--fail-on <severity>` | fail on a finding at or above that severity that no exclusion covers. `critical`, `high`, `medium`, `low`, `info` or `none`. Default `critical`. |
| `--fail-on-new` | fail on any finding no exclusion covers, whatever its severity. Requires `--baseline`. |

Two states never fail a run: `not_applicable` and `unreachable`. Each carries the
rule or the completed analysis that put it out of reach, so failing on it would
say the analysis did not happen.

| exit code | meaning |
|---|---|
| `0` | the run completed and nothing crossed the gate |
| `1` | the gate failed, or the scan itself failed |
| `2` | a usage or configuration error: an unknown format, an unreadable baseline or VEX file, `--fail-on-new` without a baseline |

The gate prints one sentence on every format and every path, to stderr where
stdout carries a document.

## The coverage line

Every human surface, and stderr for every machine format, ends with one line that
names what did not happen:

```
Coverage: 3 of 5 scanners completed; 2 did not run to completion: bandit (failed, exit nonzero),
semgrep (skipped, binary missing). Excluded from the actionable set: 1 accepted by a baseline
(accepted.json); 1 accepted by a comment in the source; 1 refuted by a VEX document
(lodash.vex.json). 2 exclusion rules were not applied, each with its reason in the report.
```

A count that shrank has a sentence beside it. That is the whole rule.

Each exclusion is attributed to the mechanism that made it, and the counts are
never pooled into one number. The four mechanisms make four different claims:

| mechanism | who decided | what the record says | lifetime |
|---|---|---|---|
| a policy rule (`policy`) | the engine, applying the rule pack | the finding becomes `not_applicable`, and the rule id is in `policy.rules` | versioned with the rule pack |
| a baseline entry (`suppression`) | a person accepting a known finding | kind, source, reason, `acceptedBy`, `acceptedAt`, optional `expires` | versioned with the customer's risk acceptance |
| an `arniko:ignore` comment | a person, in the code | the same record, with the file and line as its source | lives and dies with the line of code |
| a VEX statement | a supplier, or this run | the finding's state is refuted, and the record names the document | versioned with the supplier's advisory |

A reader who cannot tell an engine's judgement from a colleague's must trust
neither. That is why one sentence names the mechanism for every dropped finding,
and no total mixes them. See ADR-0012.

Two of the nine formats cannot carry the line inside the artifact, because their
readers do not allow one:

- **CSV** writes it as a trailer row with `state` of `coverage` when the run did
  not check everything, so a spreadsheet shows the incompleteness rather than an
  empty find. A run with complete coverage writes no trailer: an empty file then
  means "scanned, found nothing", which is true.
- **GitLab Code Quality** accepts an array of violations and nothing else, so the
  line is on stderr only. A pipeline that needs the coverage in an artifact
  should read the SARIF or JUnit report alongside it.

## What has not been checked

A format is validated against its schema and our own round-trip, and nothing
here has been through the consumer it is written for. Read this as the limit of
every claim above.

- **No CI has run.** The workflow change that sets `ARNIKO_REQUIRE_SCHEMA_TOOLS`
  and proves `java -version` before the test step exists only in this branch, and
  the GitHub account cannot run workflows at all. Every green result quoted for
  this work came from one machine, locally.
- **No testbed or end-to-end suite has run.** They need the real scanner binaries
  and a database, and they were skipped in every local run.
- **No supplier VEX document has been read.** Every VEX fixture is synthetic.
  OpenVEX, CycloneDX VEX and CSAF are read by shape; nothing here has been handed
  a document an actual vendor published.
- **No GitLab pipeline has parsed the Code Quality artifact**, and no Jenkins or
  SonarQube has parsed the Checkstyle one. No GitHub code scanning installation
  has ingested the SARIF from this branch. The schemas are the
  standard those formats are written to; a consumer is the standard they are
  tested against, and we have only had the first.
