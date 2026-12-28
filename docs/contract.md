# The Arniko contract

This is the document the Arniko output contract is written against:
[`schema/findings-2.schema.json`](../schema/findings-2.schema.json), identified as
`urn:arniko:findings:2`. It is for an engineer integrating with Arniko, or
changing it without breaking the people who integrated.

**Why the identifier is a URN and not a URL.** It used to be
`https://arniko.dev/schema/findings/2.json`, and `arniko.dev` is not delegated to
Arniko — the host does not resolve. Every document Arniko wrote stamped a URI
that a validator, an editor, or an integrator could not follow. That is a false
claim in the one field whose job is to say what the document is.

A URN names the contract without asserting an address nobody serves. The bytes are
in two places an integrator can actually reach. `schema/findings-2.schema.json`
sits inside the package, and `GET /schema/findings/2.json` answers on any running
Arniko (`application/schema+json`, the file byte for byte). When a host under
Arniko's control serves the canonical document, the identifier becomes that URL.

The record is ADR-0013, which also says what the move inside major 2 costs a
consumer: the literal they pinned changes, and nothing else about the document
does.

The problem it fixes: findings used to live in whatever shape the normaliser
happened to produce, so every consumer parsed a different one. A model
judgement would have made the answer depend on which model ran. Arniko's only
saleable property is that its output is true and auditable. Three contracts keep
it that way.

**The schema is the moat, not the model.** Whoever defines the format that
agents and pipelines consume becomes the default. The model behind it stops
mattering, which is the position you want when every six months brings a cheaper
frontier model. A regulated buyer cannot accept an answer they cannot re-derive; a
deterministic document with recorded judgements is re-derivable, a dashboard is
not.

---

## 1. The data contract — `arniko.findings/2`

One JSON Schema 2020-12 document per scan, written by the normaliser and the
code graph, never by a model. Every surface projects from it: the CLI table, the
CLI JSON, MCP, SARIF, the pull request comment. If a surface needs a field the
contract lacks, the contract changes first.

### Validating

```ts
import { assertContractDocument, contractIssues } from '@dirgha/arniko';

assertContractDocument(document); // throws ContractValidationError with every issue
const issues = contractIssues(document); // or collect them
```

`src/contract/validate.ts` compiles the committed schema with ajv. It then checks
the invariants JSON Schema cannot express: the severity and state counts match
the findings, and the coverage counts match the scanner list. A reachable finding
has a path, and the recorded verdict equals the finding's state.

**A document that fails validation is a bug, not a warning.** The CLI exits
non-zero and writes nothing; the MCP server returns a tool error. The alternative
— emitting a document a consumer cannot parse — is worse than failing loudly.

### The six states

Finite and ordered. This is the vocabulary that makes the product honest.

| state | meaning | what the document requires |
|---|---|---|
| `exploitable` | demonstrated | `stateSupport.kind: executable_proof` |
| `reachable` | attacker-controlled input reaches the sink | `stateSupport.kind: graph_path` **and** a `path` |
| `present` | a scanner reported it, or it has no code location: reachability was not determined, or does not apply | `stateSupport.kind: scanner_output` or `presence_without_location` |
| `unreachable` | analysed, and no path exists | `stateSupport.kind: graph_analysis`, `path: null` |
| `not_applicable` | excluded by a recorded rule | `stateSupport.kind: exclusion_rule` naming the rule |
| `unknown` | could not be analysed | `stateSupport.kind: unanalysed` naming the reason |

The requirement is structural, not a convention. The TypeScript type for
`state: 'reachable'` has a non-null `path`, and the schema's `allOf` rejects a
document that claims a state without its evidence. An unsupported claim does not
compile and does not parse.

`unknown` is never folded into `unreachable`, and nothing is ever called "clean".
The only honest sentence is "no findings in the analysed subset", with the subset
named.

**`present` has two kinds, and the difference is the point.** The first kind,
`scanner_output`, means reachability was a question and it was not answered: a
scanner hit whose reachability the graph did not determine. The second kind,
`presence_without_location`, means reachability was never a question: a package
advisory, an IaC misconfiguration, a secret in a manifest, with no file and line
to trace.

The reason travels in `stateSupport.ref`. `coverage.notLocated` counts those
findings separately from the files the analysis skipped
(`coverage.analysis.notAnalysed`), and the CLI's graph line names both.
Reachability states describe code-path findings; a finding with no code location
carries presence without reachability, stated in its own field rather than
inferred from silence. ADR-0014 records why: five of eight scanners once
reported 100% `unknown` while finding exactly what they were built to find, which
trains a reader to ignore the column.

What such a finding may never be: `reachable` (nothing proved a route) or
`unreachable` (the analysis never ran on it).

**The HTTP findings payload carries the state.** `GET /api/arniko/scans/:id/findings`
returns each finding with a `state` field from the vocabulary above. A consumer
that reads the API is not handed a finding with no verdict. The value is the
analysis's own answer, from what the scan recorded, and it is the same answer J0
gives for the graph cases.

A completed analysis decides between `reachable` and `unreachable`. A place the
graph could not decide is `unknown`. A weakness class with no path to walk and a
finding with no code location are `present`. A scan with no analysis at all leaves
its findings `present`, because reachability was never a question.

`exploitable` is not produced here: it requires executable proof, which a scan
record does not hold. A finding the graph proves a taint path for reads
`reachable` in this field, and it becomes `exploitable` only in the contract
document, when a proof supports it.

Two rules decide which of these a finding can reach, and both are enforced
rather than documented:

- **`unreachable` is only ever a completed analysis that excluded the path.** The
  analysis has to have found the entry points, traced from them, and bound every
  call it walked through. A call site it could not resolve is not an absence: a
  finding behind one is `unknown`, with the unresolved site named. A weakness
  class the graph has no sink kind for has no path to exclude either: a hard-coded
  credential, a missing authentication check. That finding is `present`, so it is
  never `unreachable`, and nothing about reachability is being claimed there.
- **`not_applicable` is a policy exclusion with a name.** A finding a policy rule
  suppressed stays in the document: it is emitted with the rule id as its
  `stateSupport.ref`. An operator can then see what their rule did, and a consumer
  can re-derive it. A document therefore counts a suppressed finding in
  `states.not_applicable`, and in `summary` by its unscored severity. The CLI's
  exit code ignores it, because a rule written to keep a build green must not fail
  it through a finding the document calls excluded.

**Only `arniko verify` and `scan --prove` produce `exploitable`.** A plain
`arniko scan` reports a proven value path as `reachable` with
`path.sinkConfirmed: true` and never writes `exploitable`. `scan --prove` runs an
executed check for findings whose value path the graph proved.

It works within a cap and a per-run timeout, and both are printed. Only a run that
executed earns the state.

**The invariant inference must never break: `exploitable` always means a route a
human can walk.** A path that only exists because a model asserted an edge is
`reachable` with inference at most. `judgement.rule` says
`graph_reachable_inferred`, confidence drops to `low`, and the schema will not
accept `exploitable` without executable proof.

Only verification that executes earns it. The validator enforces the edge, the
protocol cannot reach past it, and a document claiming an inferred route as
exploitable is rejected.

### Coverage and degradation

A document that silently omits a scanner is a lie by omission, so every requested
scanner appears in `scanners[]` with a status and the version its binary reported
when probed. A scanner that did not run carries a `skipReason` from a finite
vocabulary (`binary_missing`, `version_unsupported`, `service_unavailable`,
`unsupported_target`, `policy_excluded`) plus the scanner's own explanation. A
scanner that failed carries a `failureKind` (`timeout`, `exit_nonzero`,
`parse_error`, `crash`, `service_unavailable`, `version_unverified`, `internal`).
The two probe values are additive inside `arniko.findings/2`: a consumer must
tolerate an enum value it does not know rather than folding it into a clean or
missing state.

`coverage` gives the denominators: `requested`, `completed`, `skipped`, `failed`
and the ids that did not run. `risk` is Arniko's weighted severity, optional and
marked as a triage aid: it is derived from the findings, never from a judgement.

#### Binary probe v2 (missing, corrupt, wrong-version)

`src/scanners/versions.ts` runs `<binary> <version-flag>` through the shared
no-shell process runner with a bounded timeout, captures stdout and stderr, and
parses `major.minor.patch`. Each tool has a supported range in `TOOL_VERSIONS`;
the CI-pinned engines carry measured ranges and the rest stay marked unverified
until measured. The probe answers one of four kinds, and the scanner row says
which:

- `missing` — the process could not start (`ENOENT`) → `skipped` with
  `skipReason: binary_missing`.
- `corrupt` — non-zero exit, signal, timeout or unparseable output → `failed`
  with `failureKind: version_unverified`; a broken install is never reported as
  "not installed" and never runs against a target.
- `unsupported` — a parseable version outside `[min, max]` → `skipped` with
  `skipReason: version_unsupported`.
- `ok` — a parseable version inside the range; the version is recorded on the
  scanner row (`scanners[].version`) and in the scan result's `scannerVersions`.

The probe is cached for the life of the process and `resetAvailabilityCache()`
clears it. Capability coverage derives `binary_corrupt` when a capability's
failed contributors all failed with `version_unverified`, and
`version_unsupported` when every contributor was skipped for an unsupported
version; the validator rejects those capability statuses without the matching
scanner row.

#### Capability coverage (fail-closed)

Scanner counts answer "how many tools ran", not "which security capabilities
were proven". `coverage.capabilities` groups the requested scanners into a
finite capability vocabulary (`sast`, `secrets`, `sca`, `iac`, `container`,
`llm`, `supply_chain`, `sbom`, `license`, `malware`). Each one then carries a
status from a finite set: `ran_clean`, `findings`, `partial`, `binary_missing`,
`binary_corrupt`, `version_unsupported`, `error`, `skipped_by_config`,
`offline_db_stale`, `unsupported`, `not_applicable`.

- A capability is `ran_clean` only when every contributing scanner completed and
  no finding came from them. `findings` means evidence was produced and every
  contributor completed. Any contributor that was skipped or failed leaves the
  capability `partial`, the skip's own status, or `error` — never clean.
- A requested scanner with no capability mapping appears as an `unsupported`
  row rather than being omitted.
- `coverage.inScope` lists the capability ids in scope (sorted);
  `coverage.unverified` lists the ones that did not verify; `coverage.complete`
  is true only when every in-scope capability is `ran_clean` or `findings` and
  at least one capability is in scope.
- A document written before this block existed (the fields are optional in the
  schema) is read as inconclusive, never clean. The CLI exit code treats
  incomplete capability coverage as inconclusive (`2`) unless a finding crossed
  the gate (`1`).

The validator rejects any document whose `complete`, `unverified`, `inScope`,
`ran_clean` or `findings` claims disagree with the scanner rows and findings.

### Policy: a filtered scan is not a narrow one

A rules file may suppress or escalate findings after the scanners run. A
suppressed finding stays in `findings` as `not_applicable`, with the rule id as
its `stateSupport.ref`, so the document shows what the rule excluded. The
document also carries an optional `policy` block recording what the rules did:

```json
"policy": {
  "rules": [
    { "ruleId": "fixtures-are-not-secrets", "action": "suppress", "matched": 2 },
    { "ruleId": "bump-highs", "action": "escalate", "matched": 1 }
  ],
  "suppressed": 2,
  "escalated": 1
}
```

`null` when no rule matched. The block records the rule applications and their
totals: which rule matched, what it did, and how many findings it touched. A
reader can see what the rule pack decided without re-deriving it from the
findings, and a consumer can tell a filtered scan from a narrow one. `escalate`
is recorded for the same reason: a severity a rule raised is not the scanner's
own, and a reader is entitled to know which.

The totals are recomputed from the rules, and the validator rejects a rule whose
`matched` is below 1 or a total that disagrees with the rules that produced it. A
scan whose rules file failed to load carries no `policy` block and says so in
`scan.error`, so "no rule matched" and "the rules never ran" stay distinguishable.
Scanner coverage alone answers a question nobody asks about the files it never
read, so `coverage.analysis` carries the file census:

```json
"analysis": {
  "seen": 12,
  "indexed": 11,
  "notAnalysed": [
    { "reason": "language_not_modelled", "files": ["firmware/motor_link.rs"], "count": 1 }
  ]
}
```

Every source file the analysis saw is either in `indexed` or in one group of
`notAnalysed`, and the two add up to `seen`. The validator rejects a census whose
groups do not add up. The reasons are finite. `language_not_modelled` is source
in a language with no grammar, and `parse_failure` is a file the parser rejected
part of.

`excluded` is a skipped directory, listed once with the count inside, or a skipped
file. `analysis_not_run` means the graph was off, or nothing asked it a question. A
report that names eleven indexed files and stops reads as "nothing else was there";
this field is what makes the other sentence possible.

### Determinism

Same input, same bytes. Object keys are sorted by code unit
(`src/contract/canonical.ts`), findings are ordered by severity, state, scanner,
rule, file and line, and scanner entries are ordered by id. Two runs of the same
scan diff to nothing, which is what lets a customer prove that nothing changed
between them.

Finding ids are derived from content: `fnd_` plus 16 hex characters of a digest
over scanner, rule, location, title and message. They do not depend on position or
time, so an id is stable across runs and across exporter versions.

### One finding per rule and location

The adapter that applies somebody else's rules may run more than once in one
scan, because the engine does not say which rule set produced a result. When two
rule sets ship the same rule id they report the same match twice, and that
doubles every count downstream — the format totals, the risk score, the gate.

A result is therefore identified by its scanner, its rule id, its file, its line
and its CWE identifier. The rule source is not part of that identity, and the
scan reports one finding:

```json
"ruleSource":  { "id": "arniko-core", "origin": "first-party", … },
"ruleSources": [ { "id": "arniko-core", … }, { "id": "arniko-python-web", … } ]
```

`ruleSource` keeps its shape and is the first entry of `ruleSources` — the
claimant whose id sorts first, so the fields depend on the packs, not on the
order they ran. The normaliser writes it from that entry rather than taking a
second copy from the caller, so the two fields cannot name different packs.
`ruleSources` is optional in the schema, so a document written before it existed
still validates, and a scanner that applies no rules carries `null` in both. A
customer's legal review reads one licence per claimant rather than a merged one.

Nothing is merged across a file, a line, or a disjoint CWE. The weakness is
compared as a list, and one identifier in common is agreement. A pack
names the weaknesses its rule covers, and the packs do not name the same number.

A line one pack reported twice and another reported once is left unmerged, because
the document does not say which of the two the single match is. Both of the first
pack's results and the second pack's result are three findings. Over-reporting an
ambiguous line costs a row; pairing them by position costs a finding. ADR-0015
records the measurement and the reasoning.

### No secrets, ever

A finding carries the rule, the location, the path and a redacted excerpt.

Every string a scanner wrote is bounded at the producer, and the bound is marked.
A bearer message longer than 8 KiB used to fail schema validation and discard the
whole document. Every finding from that scan was lost to one field.

`message` is therefore clamped at 8192 characters with a marker, and the rest is
kept in `excerpt`. `title` is clamped at 512 and `remediation` at 8192. A `cwe`,
`owasp` or `category` too long for its cap is reported as `null` rather than in
part. The schema allows a `message` of 16384, so a consumer must treat it as
bounded prose: truncate for display, and read `excerpt` for the full text.

`redactExcerpt` replaces cloud keys, forge tokens, provider keys and any long
opaque token with `[redacted]` before the value enters the document. The matched
secret value has no field to travel in.

### Interop

Arniko's native form is canonical; external standards are projections, and each
projection is tested.

- **SARIF 2.1.0** (`src/contract/sarif.ts`) for code scanning. Locations are
  repo-relative encoded URIs against `%SRCROOT%`, rules carry deterministic
  metadata and always-present `helpUri`, results carry `ruleIndex` and
  `partialFingerprints['arniko/finding/v2']`, and control mappings sit under
  `rule.properties.compliance`. The state travels as
  `result.properties['arniko/state']` alongside confidence, the resolution rule
  and the judges' provenance hashes. A suppression names its source and expiry
  in properties, and a finding a policy excluded is emitted with `suppressions`
  naming the rule. SARIF's levels remain a triage alarm (`critical`/`high` →
  `error`); the state is what is actually known. `docs/formats.md` records the
  path normalization and fingerprint rules.
- **CycloneDX 1.6** (`src/compliance/sbom-generator.ts`) describes the
  components in the tree — the SBOM and VEX half of the picture. It does not
  carry findings, and it is not generated from this document.
- **CSAF 2.0** (`src/vex/`, signed by the Rust engine) is the advisory
  projection: findings go in, a signed VEX statement comes out.
- **OSV** identity is the join key that lets a finding be matched to any other
  feed.

The mapping is one-way and lossy by design. Losing detail in a projection is
acceptable; gaining an unverified field is not.

---

## 2. The judgement contract — who decides

Several judges are useful. Multiple authorities are not.

**J0 — the deterministic engine.** The code graph, behind
`ReachabilityProvider` (`src/judge/types.ts`). It has veto power on reachability
because it can be re-run and inspected. It cannot be outvoted.

The graph spike implements this interface; until it does, `unavailableReachability`
answers every query with a refusal and no finding is ever called unreachable.

**The Binder — a third role, and a different write path.** A binder is a model
that proposes call edges for unresolved call sites, as data, never as a verdict.
It is not a judge: a judge writes an opinion and a binder writes an edge. Neither
writes a verdict.

`engine.binders` proves which binders were *registered* for the run, and
`bindings[]` records what each one proposed. Those two fields together are the
audit trail, because a document cannot testify that a model ran beyond the
proposal it carries.

The graph thread measured why this is separate. Letting static name matching
fill in unresolved call sites raised repo-internal binding from 54.7% to 83.4%.
It recovered neither missed CVE, and turned one exploitable verdict into ten — at
least three of them wrong. A name match is not a call edge.

What worked was a model naming one ambiguous binding among five identical
`createColumn` methods. That gave a real six-hop route and left the true positive
untouched. The run covered 2,880 unbound sites in a 96k-line repo, up to 8
candidates each, ~1.2M input tokens, under a dollar.

So the proposal lands in a bindings file, and the deterministic graph must still
find a path through those edges before any state changes. The document records
each binding with the same rigour as a judgement. That record carries model id,
version, prompt hash, a digest of the response, how many candidates it weighed and
the target it selected (`bindings[]`, `engine.binders`). Every hop of a route
says whether
static analysis resolved it or a binder proposed it, and `path.inferredEdges`
counts them, so a reader can see which hops were inferred.

**J1..Jn — model judges.** Independent, blind to each other (a judge receives a
`JudgeInput` and never another judge's verdict), same prompt, same temperature 0.
Each returns strict JSON: `verdict`, `confidence`, `evidence[]`, where every
evidence item cites a graph node id or a `file:line`. A judge that returns a
verdict with no citation is **discarded rather than down-weighted** — a verdict
without evidence is not a weaker opinion, it is not an opinion.

**Zero model judges is the default.** Nothing in this repository talks to a
model. `new JudgementProtocol()` is J0 over a refusing provider and no models,
and it is a complete, valid run.

### Resolution

1. **J0 vetoes.** An analysis that completed and found no path makes the finding
   `unreachable`, and no model vote overrides a graph run.
2. **`exploitable` requires executable proof.** Model consensus never grants it,
   and a judge that claims it without proof is discarded
   (`discardedReason: exploitable_without_proof`).
3. **Disagreement lowers, never raises.** A model vote above what the evidence
   supports is capped; a plurality below it is taken as the model layer's answer.
4. **A tie is `unknown`, with the disagreement recorded,** not a coin flip.

### Where this deviates from the specification, and why

The plan (`plans/ARNIKO-CONTRACT.md`) says two things that pull against each
other: model disagreement lowers the verdict, and swapping models changes no
field a consumer sees. Both cannot hold at once. If a dissenting model can lower
a `reachable` verdict to `present`, then the state a consumer reads depends on
which judge set was registered. That is exactly what the contract exists to
prevent.

This implementation keeps the second, because it is the one with a test behind it
that the whole design is measured by:

- **`state` is deterministic.** It comes from J0, executable proof, an excluding
  rule, or the scanner — never from a vote.
- **Rules 3 and 4 govern the model layer's recorded verdict**, published as
  `judgement.model.{agreement, verdict, dissent}`. The model layer still resolves
  by taking the lower on disagreement and returning `unknown` on a tie, and every
  dissent is recorded in `judgement.disagreement`. It simply cannot rewrite the
  verdict.
- **Consequence:** adding, removing or replacing models can change the recorded
  provenance and nothing else. Precision degrades to what the deterministic
  layer knows; nothing a consumer reads moves.

`tests/contract/model-swap.test.ts` holds this: two judge sets that disagree with
each other, one set of findings, and a byte-comparison of everything except
`engine.judges`, `judgement.judges`, `judgement.model` and
`judgement.disagreement`. If a future change lets a vote move a verdict, that
test fails.

The other reading is one line in `src/judge/resolver.ts`: the provenance block
is computed from the same records the state is. So the decision can be revisited
deliberately rather than by accident.

### Provenance and re-derivation

Every verdict records the judges that ran. The record holds `id`, `kind`, `version`,
`promptHash`, `responseHash` (a digest of the raw response), the verdict each
returned, its confidence, its citations, and whether it was discarded and why.
`engine.judges` records the judge set for the run. Six months later, when the
model underneath has changed, a verdict can be re-derived from what was asked
(`promptHash`), who answered (`version`) and what they said (`responseHash`).

---

## 3. The presentation contract — how it reads

Same verdict, same words, on every surface. It is a specification, not taste, so
`src/contract/present.ts` enforces it. Every presenter builds its text and runs
`findViolations` on it, then throws `PresentationViolation` rather than printing
something that breaks the rules.

**Sentence order.** Verdict first, then the path, then the fix. A reader who
stops after one sentence knows whether to act.

**Every claim carries its evidence.** Severity, state and confidence appear
together or not at all. A bare `critical` is a violation, and so is a line that
names a severity without naming the state and the confidence beside it.

**Denominators, not absolutes.** "2 of 4 scanners completed", never "scan
complete". "No findings in the analysed subset", never "clean".

**Path rendering.** A path reads `handler (src/api.ts:10) → build_query (src/db.ts:12)`.
On a narrow surface it is collapsed to the ends with a hop count, and a hop that
came from a binder's proposal is marked `(inferred edge)`. A reader can then tell
a walked route from one that leans on an assertion.

**Tone.** Plain, declarative, no alarm adjectives, no urgency language, no emoji,
no exclamation marks. The reader is a tired engineer at 11pm or an auditor with a
checklist.

**Surface rules.**

| Surface | Carries | Never carries |
|---|---|---|
| CLI table | state, severity, confidence, `file:line`, first hop, scanner | full path, JSON |
| CLI JSON | the whole contract, exactly as the schema describes it | human prose |
| PR comment | verdict sentence, path, fix, at most 5 findings with the omitted count | a summary standing in for findings |
| SARIF | location, rule, controls, state property, provenance hashes | prose |
| MCP | contract JSON plus the alias fields consumers expect | banners |

**Degradation.** A skipped scanner is named where its findings would have been,
in the same position every time — the coverage line, immediately after the
headline — not in a footnote.

### What was scanned

`scan.target` names the thing the scan was run against. `kind` is `path` for
something on disk, `image` for a container image reference, and `unknown` when
the caller held no target; `value` is the identifier the caller gave. A container
target also carries `digest`, the identity the reference resolved to, because a
tag is mutable and a result that names only a tag cannot be reproduced. A path
target carries `digest: null`, and so does an image whose digest the scanner did
not report.

Every document this build writes has the field present, null rather
than absent, so a consumer cannot read "no digest recorded" as "not an image".
The schema permits it to be absent as well, because a document written before
container scanning existed is still a valid `arniko.findings/2` document.

What the digest identifies depends on where the image came from. For an image
pulled from a registry it is the manifest digest, and `repo@digest` is a
reference anyone can pull. For a locally built image it is the image's own id,
which identifies the content that was scanned and is not something a registry
serves.

A finding inside an image is located by the package it sits in
(`busybox@1.36.1-r20`), not by a file path. Trivy names the artefact it read as
one label for the whole image, which would put every finding at the same
location. The image itself is the scan's target, recorded once with its digest.

### A stale answer is reported; an empty one is not

Every adapter that reads an advisory database follows one rule, and it is not
symmetrical. Findings it did produce are reported, with the database's state
beside them, because a stale answer labelled stale is worth more than no answer.
An *empty* result is refused when the database can no longer support it, because
the missing finding may have been published after the database was built.

### The aliases, and the version bump

`arniko scan --format json` writes the contract document and nothing else, so it
validates against the schema with no caveats. The MCP result is the same document
plus the field names agent harnesses already parse. It carries
`scanner` (some harnesses call the tool `scanner`), `rule_id` next to `ruleId`,
`description` next to `message` and `tools` next to `scanners`. It also carries
the flat
`scanId`/`status`/`target`/`startedAt`/`completedAt`/`durationMs`/`error` block.

Each alias is copied from its contract field, never computed separately, so two
names for one value cannot disagree. Calling `contractPart(projection)` gives the
document back byte for byte, and that round trip is a test, not a promise
(`tests/contract/projection.test.ts`).

`schemaVersion` is now `arniko.findings/2`. That is a major bump and it is
deliberate: v2 adds states, coverage and judgement provenance. Everything v1
carried is still present, so a consumer that reads fields and ignores the version
keeps working; a consumer that gates on `arniko.findings/1` must accept the new
string.

---

## Changing the contract

Within a major version, change is additive only. A field may be added. The way
`scan.target.digest` arrived with container scanning was additive, because no
existing document had to carry it.

A field may not change meaning, become required, or disappear. Anything else is a
new major document at a new URI, shipped alongside the old one.

An enum may also be widened within a major version, because a new member leaves
every document that already validates still valid. That makes exhaustive
switches and cached schema copies the consumer's risk to carry, so the contract
says what to do with a member it does not recognise. Treat it as the field's
category default rather than as a validation failure.

For `skipReason` that default is "skipped for a reason this client does not know",
never a completed scan. A client that validates against a cached schema treats the
unknown member as a skip for that reason rather than rejecting the document. For
`failureKind` the default is a failure whose cause it does not know, which is
still a failure and still keeps the findings beside it.

The two halves have to move together:

1. `schema/findings-2.schema.json`
2. `src/contract/types.ts`

`tests/contract/schema-types.test.ts` validates the same fixtures against both
and compares every enum, so a change to one that the other does not follow fails
before it reaches a consumer.
