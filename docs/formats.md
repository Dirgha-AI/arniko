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
| `findings-json` | JSON findings with the documented field set | the field list in the tests |
| `emacs` | Emacs compile-mode lines: `path:line:column: severity state: message [rule]` | the line grammar in the tests |
| `vim` | Vim quickfix lines: `path:line:column: message [rule] (severity, state)` | the line grammar in the tests |
| `gitlab-sast` | GitLab SAST report JSON | GitLab's published SAST report schema (second-precision timestamps) |

Aliases: `human` for `text`, `gitlab-code-quality` for `gitlab`,
`gh-annotations` for `github`, `junit-xml` for `junit`, `gitlab-sast-report`
for `gitlab-sast`, `json-fields` for `findings-json`. An unknown name is a usage
error with exit code 2, not a quiet fall back to the table.

## Output flags

`--text`, `--emacs` and `--vim` select a format; two of them, or one beside a
different `--format`, is a usage error. `--junit-xml <file>` and
`--gitlab-sast <file>` write that format to a file beside the main report, so a
pipeline does not need `-o` for every format. `--sarif <file>` does the same.

`-o` and `--output` write the report to a local file. A URL destination is
refused before the scan runs for `--output`, `--sarif`, `--junit-xml` and
`--gitlab-sast`: Arniko writes files and does not upload. A missing value and a
directory path are refused too.

`--files-with-matches` prints only the target names that contain a finding, one
per line, sorted and deduplicated. It requires `--experimental` and cannot be
combined with `--format` or a format selector. Coverage and the gate sentence
stay on stderr.

The editor formats print the contract's column, or `0` when it records none. A
finding with no location is reported against the scanned target at line 0,
column 0. A newline in a message becomes a space, so one finding is one line.

The third-party schemas are vendored under `schema/external/` with their source
URL and sha256 in [`sources.json`](../schema/external/sources.json), so validation
runs offline and a hand-edited schema fails a test. The JUnit check runs a real
XSD engine, which needs a JDK; set `ARNIKO_REQUIRE_SCHEMA_TOOLS=1` to make a
missing JDK a failure instead of a skip. CI sets it.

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

A finding with fix data carries SARIF `result.fixes`: the description is the
deterministic remediation text and the structured object (`fixedVersion`,
`firstPatched`, `upgradePath`) is preserved on `properties["arniko/fix"]`. The
change is a zero-width no-op marked data-only; nothing in the suggestion path
runs a command or applies a patch.

## SARIF 2.1.0

Every SARIF run is a projection of one contract document. Rules sort by id and
results keep contract order, so two projections of one document are
byte-identical.

Locations are repo-relative POSIX URIs. Each path segment is percent-encoded, so
spaces and non-ASCII text survive an upload. Every `artifactLocation` names
`uriBaseId: "%SRCROOT%"`, and `run.originalUriBaseIds` maps that symbol to
`file:///`. Windows separators become `/`, a leading slash or drive is stripped,
and `.` or `..` segments are resolved. A path outside the scan root becomes
`external/<basename>`, with the reported path in
`properties["arniko/originalPath"]`. A finding with no location gets no
`locations` entry.

Each result carries `partialFingerprints["arniko/finding/v2"]`. The value is
base64 of the SHA-256 of five fields joined by NUL: scanner, rule id, normalized
repo-relative path, line and title. The absolute scan root is never part of it,
so relocating a checkout keeps alert identity stable. The legacy `fingerprints`
object stays for one minor release as a deprecated mirror: `arniko/v1` hashes
title and description, and `arniko/finding/2` is the contract finding id derived
from the normalized path.

Every rule carries deterministic metadata. `name` is `arniko_` plus a lowercase
slug of the rule id. `helpUri` is the CWE definition when a CWE parses, else
`docs/rules.md#<slug>` with an anchor on that page. Each rule has short and full
descriptions, `help.text` with the title and remediation, sorted unique tags, and
`defaultConfiguration.level` set to the highest severity under that rule.
Results carry `ruleIndex` into `tool.driver.rules`. The driver adds
`organization: "Dirgha"` and `semanticVersion` when the version parses as SemVer.

A suppression carries a justification and three properties:
`arniko/suppressionKind`, `arniko/suppressionSource` and
`arniko/suppressionExpires`. Inline comments map to `inSource`; baseline and VEX
records map to `external`. A policy exclusion with no recorded suppression also
maps to `external`, naming the policy rule. `unreachable` and `unknown` findings
are never suppressed. `suppressions: "none"` writes no suppression entries.

Run properties carry `coverage` counts, plus `capabilities` and `complete` when
the contract supplies them. The invocation records `executionSuccessful` and
names every skipped or failed scanner in a notification, so an empty result set
is never mistaken for a clean one.

## GitLab SAST report

`--format gitlab-sast` and `--gitlab-sast <file>` write the GitLab SAST report
shape: a `version`, a `vulnerabilities` array and a `scan` block. Each
vulnerability carries a deterministic UUID derived from the contract finding id,
a severity from GitLab's vocabulary, the scanner, a repository-relative location
and identifiers (the CWE when one parses, otherwise the rule or scanner).
Timestamps are second precision with no zone suffix, as GitLab's schema
requires. A suppressed finding stays with `Info` severity and the suppression in
its description. `scan.status` is `success` only when every scanner completed.

## The findings JSON projection

`--format findings-json` writes one object per finding with the documented field
set: `check_id`, `path`, `start`, `end`, `extra`, `engine_kind`, `fix`,
`message`, `metadata`, `severity`, `lines`, `metavars`, `is_ignored`,
`fingerprint` and `state`. Every value comes from the validated contract
document.

`metavars` is always an empty object, because native findings carry no
metavariable bindings. `end` mirrors `start`, because the contract records a
point and no end span is invented. `lines` is the redacted excerpt or null.
`is_ignored` is true when a baseline, inline comment or VEX statement excluded
the finding. `fingerprint` is the contract's content-derived finding id. The
top-level `errors` array names every scanner that did not complete, with its
status, reason, failure kind and skip reason.

## SARIF result fields

Every SARIF result carries `ruleId`, `ruleIndex`, `level`, `message.text`, the
location region when the finding has one, `properties` with the state, severity,
confidence, judgement rule and provenance, `partialFingerprints` and
`fingerprints`. `fingerprints["arniko/finding/2"]` is the contract finding id;
`partialFingerprints["arniko/finding/v2"]` is the relocation-stable hash. Local
and connected runs share one container, and the fields documented here are the
ones Arniko emits. No peer scanner name or version is claimed.

## SARIF fixes

A finding with a validated rule-defined fix carries `result.fixes`. Each entry
has a description and `artifactChanges` with the artifact URI, a `deletedRegion`
and `insertedContent` (the replacement text). The URI is the repo-relative path
against `%SRCROOT%`, encoded like the result location. `deletedRegion` runs from
the finding's start column to the end of the line, `endColumn` exclusive. The
fix artifact is a suggestion: it does not prove that `--autofix` ran, and it is
not a merge commit. Dependency fix suggestions keep their zero-width data-only
replacement and their structured data on `properties["arniko/fix"]`.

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
| `1` | the gate failed, or the scan itself failed after its scanners ran |
| `2` | inconclusive: no scanner completed (the named reason is printed), some requested scanners did not complete, every finding is `unknown`, or `--prove` was requested and the proof layer was unavailable or inconclusive |
| `3` | a usage or configuration error: an unknown format, an unreadable baseline or VEX file, `--fail-on-new` without a baseline |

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

A run where no scanner completed prints the scanner status table, the named
reason and the coverage line. It prints no findings table. The coverage line is
the last line on the table surface too. The plain-text report carries the same
coverage line inside its own body and says `Findings: not reported — no scanner
completed a scan.` instead of claiming there were none.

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
