# Glossary

The vocabulary this product depends on. A change that misuses one of these words
is wrong even if it compiles, because the words are how the product keeps its one
claim: it does not fabricate.

Each entry says what the word means here and, where it matters, what it forbids.

---

**analysed subset** — The part of a target that actually got examined: the files
a scanner parsed, the languages the graph supports, the scanners that ran. Every
honest statement about a scan is a statement about this subset, named.
*Requires:* the coverage denominators that define it.

**admit** — A taint admission assessment for one path witness whose validated
path start matches a source directive under its rule scope.
*Forbids:* treating it as exclusion authority, a finding state, all-source coverage,
or attestation of sink identity, source range/span or current source revision.

**arrival evidence** — The record that an executed check actually reached the
code under test: process output, an HTTP response, a log line the payload caused.
A proof record without arrival evidence is not a proof.

**assumed / configured / measured** — The three provenances a risk factor can
carry. `measured` means a tool, a graph, a manifest or an execution produced the
value. `configured` means the owner said so, such as asset value. `assumed` means
nobody measured it, and the value is 0.5 — the midpoint, never 0.
*Forbids:* an assumed factor rendered as a measurement.

**binding** — A decision that an unresolved call site refers to a particular
function. It is *data*: recorded with proposer, version, prompt hash, response
digest, candidate count and selected target. The graph must still walk a route
through it.
*Forbids:* a binding becoming a verdict on its own.

**bundle** — One signed archive carrying what an air-gapped install needs: rule
packs, the credential pack, feed snapshots, advisory databases, an SBOM and
assets. Its manifest lists every file's digest, and the signature covers the
manifest.
*Requires:* a pinned public key before it is trusted.
*Forbids:* treating the signer key inside the archive as trust, and installing a
bundle whose manifest did not verify.

**claimed finding** — A finding more than one rule source reported. Two packs that
ship one rule id match the same code on the same line, and that is one finding
with several claimants, not several findings. Its identity is the rule, the file,
the line and the CWE; the packs live in `ruleSources`, and `ruleSource` is the
first of them.
*Forbids:* counting a claimed finding once per pack.

**clean** — Not a word this product says. A run that found nothing has "no
findings in the analysed subset", with the subset named. "Clean" asserts absence
over a surface nobody measured.
*Forbids:* the token in any user-facing output; `src/contract/present.ts` throws
rather than print it.

**code lifecycle** — Workflow context for one run's ref: `production` only on
an explicitly primary branch, `pre_production` on a change request, and `unknown`
for every other ref or missing, invalid or conflicting scope.
*Requires:* run/ref evidence supplied separately from the finding.
*Forbids:* a branch-name convention, non-primary branch, rule, language or
execution outcome supplying a default lifecycle; treating a primary-target
change request as production; unknown lifecycle changing the finding's own state.

**conformance annex** — One auditable document per run, written by `arniko annex`:
the coverage, the findings with their reachability split, the SBOM, the resolved
container digest, and a clause table for IEC 62443-4-2, the EU Machinery
Regulation and the Cyber Resilience Act. Each clause is `met`, `not_met`,
`not_applicable` or `not_evidenced`.
*Forbids:* calling it a certification, and marking a clause `met` on incomplete
coverage, an `unknown` finding or a process obligation.

**contract document** — One instance of `arniko.findings/2`
(`schema/findings-2.schema.json`): findings with their states and evidence,
per-scanner status, coverage denominators, judgement provenance, engine versions.
Every surface projects from a validated document rather than from an internal
scan result.

**coverage denominators** — The counts that make a coverage claim meaningful:
how many scanners were requested, how many completed, how many were skipped, how
many failed, and over what file set. A findings count without denominators is a
claim about an unknown surface.

**SBOM coverage** — What an SBOM inventory read and what it did not: sources
read or unreadable, packages in the document, dependencies unresolved, and
packages whose licence the tree does not state. A missing version or licence is
`unknown`, never a default.
*Forbids:* filling an absent version with `0.0.0` or an absent licence with
`MIT OR Apache-2.0`; a lockfile entry with no version disappearing from the
document.

**deliberation** — One local human or policy action — `accept`, `override` or
`ignore` — recorded over an imported external finding. The record keeps the
native finding's id and state unchanged, keeps the external finding's own id,
source, model and verdict in a separate namespace, and keeps the actor, purpose,
rationale and time apart from both. A refusal, cancellation or failure is a
record with a reason. *Forbids:* changing a native finding's state, closing a
finding on a failed or cancelled action, sharing an external finding id with a
native finding, and treating an external model's verdict as a deliberation actor.

**display-only grouping** — Arranging existing findings for a reader, here by
exact `rule` equality with null as a distinct group. The original objects,
evidence and input array remain unchanged, and ordering is deterministic.
*Forbids:* prefix or fuzzy identity, deduplication, score mutation, or treating
display order as a measured priority, history or confidence.

**entry point** — A function from which attacker-controlled input can enter the
program: an HTTP route registration, a CLI that reads argv or stdin, a message
handler. Discovered syntactically by `src/graph/build.ts`.

**evidence** — What a claim rests on, recorded in the document itself: an
executed check with its arrival evidence, a graph path with its hops, a scanner's
output with its tool and rule, an exclusion rule with its name, an unanalysed
reason. A state without its evidence cannot be written: the types do not compile
and the schema does not parse.

**exploitable** — Demonstrated. A check ran and the assertion arrived. Only
`src/verify/state.ts` grants it.
*Requires:* `stateSupport.kind: executable_proof`, an executed record with a
failing assertion.
*Forbids:* a model consensus, a static path, or a graph route ever producing it.

**exposure** — How reachable a service is from the network, measured from
Kubernetes manifests, docker-compose files and Dockerfiles. 1.0 internet-facing,
0.7 internal with an auth gate, 0.4 internal without one, 0.1 deployed but
published nowhere, 0.5 unknown.
*Forbids:* lowering the factor because an auth gate exists; the gate is recorded
beside it.

**false clean** — The product's central defect class: a failed, empty, unparsed or
unrun analysis presented as a scan that found nothing. Five instances shipped in
one batch before `src/scanners/execution.ts` existed.
*Forbids:* an empty findings list standing in for a broken tool.

**finding-category metadata** — A caller-supplied value, separate from the
finding document, that assigns exactly `security`, `correctness` or
`maintainability` to a particular `ContractFinding` object. The category filter
keys metadata by object identity, preserves each original finding, and accounts
for every input as a match or an exclusion: `missing_metadata`,
`unsupported_metadata` or `not_selected`. Multiple selected categories use OR;
cross-facet AND requires explicitly composed independent filters.
*Forbids:* inference from `ContractFinding.category`, severity, state, CWE,
`rule`, `ruleSource` or `ruleSources`. It also forbids inference from analysis
findings, `judgement`, confidence, evidence, failures or result counts.
Normalization of invalid values and treating an exclusion as a finding state or
a claim that other findings do not exist are forbidden.

**gate** — The checks that must pass on the exact tree being shipped:
`pnpm gate` (lint, typecheck, typecheck of tests, full suite), `pnpm gate:rust`
when a crate changed, plus a self-audit and an independent review. Recorded in the
pull request, not inferred from a badge.

**inferred edge** — A hop in a path that a resolver or a binder proposed rather
than the source resolved. Every hop records its kind; a path containing one is at
most `reachable`, with `low` confidence.

**narrowing** — Reducing the analysed subset: fewer languages, fewer scanners,
fewer files, a different path than the one asked for. Narrowing is honest when the
coverage denominators record it and the sentence says "in the analysed subset",
and it is a defect when the claim stays the same while the surface shrinks.
*Forbids:* a silently narrowed scan reported in the same words as a full one.

**not_applicable** — Excluded by a stack or policy rule that applies to this
finding.
*Requires:* `stateSupport.kind: exclusion_rule` naming the rule.

**not_analysed** — The graph could not answer: the file was not indexed, the line
is inside no function, or the repository produced no entry points. Its reason
always begins with `unknown:`. Mapped to the contract as `unknown`.

**path** — An ordered list of hops from an entry point to a sink, each with file
and line, the way it was traversed, and whether the edge was resolved or inferred.
The path is the evidence for `reachable`; without it the state is not claimed.

**present** — A scanner reported it and reachability was not determined.
*Requires:* `stateSupport.kind: scanner_output`. This is the honest default, not
a failure.

**proof record** — The artefact of verification: the generated check, the
executed run, the image id, the assertion that fired and the arrival evidence.
Only a `proven` record with an execution and a failing assertion may be promoted.

**provenance** — Where a value came from, recorded with the value. For a risk
factor: `measured`, `configured`, `assumed`. For a document: the engine, the
judges, the binders, their versions and prompt hashes.

**rule filter / ruleset filter** — `filterFindingRules` selects existing native
findings by exact, case-sensitive ids. Selections are ORed within each facet
and ANDed across both. Native rule evidence is `finding.rule`; native ruleset
provenance is `ruleSource.id` and `ruleSources[].id`. Both public barrels
expose this local projection; it never scans, changes evidence, or infers names.

**supplemental ruleset name** — Explicit caller metadata recorded in
`FindingRuleEntry.rulesets`, kept apart from the native provenance evidence.
A name cannot be inferred from a rule-id prefix, substring or policy record.
*Forbids:* describing caller metadata as native provenance.

**reachability** — Whether code runs because of input an attacker controls. It is
not "is this file used": it is a question about a route from an entry point to a
sink, answered by a graph with four states, and it is not the same claim as
exploitability. `reachable` means the route exists in the analysed graph;
`exploitable` means a check executed.

**reachable** — Attacker-controlled input reaches the sink, or the control path
does, with a recorded path.
*Requires:* `stateSupport.kind: graph_path` **and** a `path`. An inferred edge
drops confidence to `low` and the rule to `graph_reachable_inferred`.

**rule-author confidence** — Explicit `low`, `medium` or `high` metadata from a
rule author or caller, kept in a stable-finding-id-keyed dictionary beside the
finding. It selects findings only when `kind: "rule_author"` is explicit. It is
not `judgement.confidence`, and it does not restate evidence or analysis support.
*Forbids:* treating it as an inferred probability, percentage or likelihood,
defaulting a missing label, or using `judgement.confidence` as a fallback.
**refused** — A separate directive-level outcome: the source directive is malformed
and cannot participate in admission. It is not a finding state or a scanner failure.

**retain** — A taint admission assessment for a supported path that no supplied
source directive covers. The witness stays visible; retaining it is not a reachability
or exploitability judgement.
**external compatibility comment** — One bounded source comment that carries the
lowercase `nosemgrep` token alone or with an exact colon-separated rule-id list.
It is parsed by `src/triage/externalComments.ts` for syntax only. Placement and
application are separate decisions, and native `arniko:ignore` directives are
unchanged.
*Forbids:* prefix, substring or case-folded rule matching, prose or malformed
input acting as a directive, and treating it as a native `arniko:ignore` comment.

**risk score** — The product of five factors — base, reachability, exposure,
exploitability, asset value — with every factor recorded. The scan-level score is
a union of the finding risks: `100 × (1 − Π(1 − rᵢ/10))`, never above 100. It
orders scans; it is not a CVSS equivalence.

**scanner status** — One of `completed`, `skipped`, `failed`, per scanner, always
present in the document. A scanner that is silently omitted is a lie by omission.

**sink** — A function call where dangerous work happens: command execution, SQL,
file write, file read, dynamic code, deserialisation, outbound HTTP. Resolved
against the file's own imports, so `child_process.exec` is a sink and
`re.exec(s)` is not.

**sourceDirective** — Structured evidence for a parsed taint source annotation:
a stable `ref`, an exact rule scope or explicit `null`, and the source file/line. An
empty directive list means none were supplied, not that source has no annotations.

**skip reason** — Why a scanner never ran, from a finite list so a consumer can
branch on it: `binary_missing`, `service_unavailable`, `unsupported_target`,
`policy_excluded`. A licence refusal is `policy_excluded` with the licence named
in the reason, so the row says which licence and not merely that one applied.
*Forbids:* a skipped scanner with no reason, or a reason that names nothing (a
stack frame, a bare error class, the adapter's own name). A failure has its own
vocabulary: `timeout`, `exit_nonzero`, `parse_error`, `crash`, `service_unavailable`, `internal`.

**SLA class** — `P0`–`P4` plus `excluded`: how soon someone has to look, derived
from the scored factors. Triage is a commitment Arniko keeps; the remediation
window is advisory. The class is reported beside severity, never instead of it.

**state** — The judgement about one finding, from six values and no others:
`exploitable`, `reachable`, `present`, `unreachable`, `not_applicable`,
`unknown`. Each value carries a different required evidence, structurally.
*Forbids:* any seventh value, a state without its evidence, and any state produced
by a model vote.

**state support** — The evidence field that pairs with a state
(`stateSupport.kind` plus `ref`). It is what makes an unsupported claim
uncompilable and unparseable rather than merely discouraged.

**taint admission assessment** — The guard's per-path answer: `admit`, `retain`
or `unknown`; malformed directives are separately `refused`. Its `unknown` names
missing or invalid path provenance and is not the six-state finding `unknown`: it has
no `stateSupport`, does not alter a finding, and never becomes exclusion authority.

**taint** — The value-flow question the graph answers: does a value derived from
attacker input reach a sink's argument. Tracked as a member-path prefix, not a heap
model, and the README lists every approximation.

**unknown** — Could not be analysed.
*Requires:* `stateSupport.kind: unanalysed` with a reason.
*Forbids:* folding it into `unreachable`; it is the honest answer, and it is a
different sentence from "no route exists".

**unreachable** — Analysed, and no path exists.
*Requires:* `stateSupport.kind: graph_analysis` from a **completed** analysis over
resolved edges, with `path: null`.
*Forbids:* an absence claim built on an unresolved edge, an unindexed file, or a
repository with no discovered entry points. Read it as "the graph found no route".

**verification verdict** — `proven`, `not-reproducible`, `inconclusive`.
`inconclusive` is not a soft `proven`: a check that never ran, timed out, or failed
for its own reasons proves nothing, and the record says which happened.
