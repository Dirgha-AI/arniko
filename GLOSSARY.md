# Glossary

The vocabulary this product depends on. A change that misuses one of these words
is wrong even if it compiles, because the words are how the product keeps its one
claim: it does not fabricate.

Each entry says what the word means here and, where it matters, what it forbids.

---

**adapter advisory** - What an allowlisted agent adapter said during a scan, kept
beside the scan's findings and never among them. It carries the run id, binary,
fixed argv, version, prompt digest, sandbox facts and scratch directory; its
provenance says `contributesFindings: false`. A `ran` advisory proves a sandboxed
process ran and nothing about the code. A missing, failed or refused agent keeps
its own status and leaves the scan's verdict, findings and scanner reports alone.
*Forbids:* an advisory entering `findings`; an advisory changing a risk score or
a scan status; and an agent's failure being reported as a clean scan.

**agent adapter** - A port that runs an installed coding-agent CLI over a
workspace and captures its output. The allowlist owns the binary and the argv;
the prompt goes to the child's stdin. A planned adapter is `skipped`, a dry run
starts nothing, and a run ends `ran` only when the adapter's own terminal event
arrived. The process runs in a disposable sandbox: the network is removed unless
the operator set `adapters.network: egress`, the host is read-only, and the
writable workspace is a copy the run deletes afterwards.
*Forbids:* a workflow file naming an executable or an argument; an agent's
message counted as a finding; running on the host because the sandbox is
missing; and a zero exit with no readable answer called a run with nothing found.

**adapter error** - A failure of the adapter's sandbox layer, reported as
`failureKind: adapter_error`: the backend could not start, the copy could not be
made, the copy could not be removed, or bubblewrap reported its own setup error.
It is an adapter and run-record value, not a scanner `failureKind`, because an
advisory is not a scanner report.
*Forbids:* reporting it as a finding, as `skipped`/`binary_missing`, or as a scan
with nothing found; and calling a run `ran` when its copy survived.

**analysed subset** — The part of a target that actually got examined: the files
a scanner parsed, the languages the graph supports, the scanners that ran. Every
honest statement about a scan is a statement about this subset, named.
*Requires:* the coverage denominators that define it.

**arrival evidence** — The record that an executed check actually reached the
code under test: process output, an HTTP response, a log line the payload caused.
A proof record without arrival evidence is not a proof.

**attestation** — The `attestation.json` document an export bundle carries: the
bundle digest, the tool and scanner versions, the adapter ids that ran, and the
finding and claim counts, with no path, hostname, secret or clock. It is signed
when a key is configured, and the signature is detached.
*Forbids:* calling an unsigned bundle verified; and putting a timestamp or a
target path in the attestation.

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

**bundle digest** — One SHA-256 over the manifest and every payload entry, with
entry names sorted and JSON line endings folded to LF. It is recomputed from the
stored bytes, so two exports of one scan carry the same digest whatever order the
archive lists them in.
*Forbids:* a digest that reads a clock, a file order or a platform line ending.

**canonical finding** — A de-duplicated finding projected from
`arniko.findings/2` as `arniko.canonical-findings/1`. It has a stable `cfnd_` id
derived from its merge key and keeps every claim it merged in `sources`.
*Forbids:* a canonical finding whose state, severity or path was taken from a
different claim than its representative.

**claim** — One scanner's report of one finding, before de-duplication. A claim
carries its own scanner, rule, severity, state and evidence, so a merge can be
audited rather than trusted.
*Forbids:* dropping a claim because another scanner reported the same thing.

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

**complete / partial bundle** — An export bundle is complete only when the scan
completed, every requested scanner completed, and the code analysis did not
fail. Anything else is partial, and `partialReasons` names the evidence that
made it so.
*Forbids:* calling a bundle complete because its ZIP was written.

**contract document** — One instance of `arniko.findings/2`
(`schema/findings-2.schema.json`): findings with their states and evidence,
per-scanner status, coverage denominators, judgement provenance, engine versions.
Every surface projects from a validated document rather than from an internal
scan result.

**coverage denominators** — The counts that make a coverage claim meaningful:
how many scanners were requested, how many completed, how many were skipped, how
many failed, and over what file set. A findings count without denominators is a
claim about an unknown surface.

**doctor** — `arniko doctor`: the preflight that states whether this machine
can run a scan. It reports the Node version, each default-set scanner binary
on `PATH` with its version, the rule source the next scan would use, and the
advisory database path. Every failed check carries the command that fixes
it. It writes nothing and installs nothing.
*Forbids:* a doctor that downloads or installs a scanner; a missing binary
reported without its install command; and confusion with **version-doctor**,
which reports version drift and asks nothing about the machine.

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

**reachability** — Whether code runs because of input an attacker controls. It is
not "is this file used": it is a question about a route from an entry point to a
sink, answered by a graph with four states, and it is not the same claim as
exploitability. `reachable` means the route exists in the analysed graph;
`exploitable` means a check executed.

**reachable** — Attacker-controlled input reaches the sink, or the control path
does, with a recorded path.
*Requires:* `stateSupport.kind: graph_path` **and** a `path`. An inferred edge
drops confidence to `low` and the rule to `graph_reachable_inferred`.

**risk score** — The product of five factors — base, reachability, exposure,
exploitability, asset value — with every factor recorded. The scan-level score is
a union of the finding risks: `100 × (1 − Π(1 − rᵢ/10))`, never above 100. It
orders scans; it is not a CVSS equivalence.

**scanner status** — One of `completed`, `skipped`, `failed`, per scanner, always
present in the document. A scanner that is silently omitted is a lie by omission.

**severity ranker** — A deterministic config that orders canonical findings. Each
priority is the sum of a severity component, a state component and the integer
deltas of the rules that matched, and every matched rule is recorded.
*Forbids:* a model deciding the order, or a position with no recorded arithmetic.

**sink** — A function call where dangerous work happens: command execution, SQL,
file write, file read, dynamic code, deserialisation, outbound HTTP. Resolved
against the file's own imports, so `child_process.exec` is a sink and
`re.exec(s)` is not.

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

**unsigned bundle** — A bundle whose attestation carries no signature. Its digest
can be recomputed and its entries match, but nothing attests that the bytes did
not change before it was handed over. `arniko verify` reports it as `unsigned`
and exits 3, never as valid.
*Forbids:* treating an intact unsigned bundle as verified or as authored.

**verification verdict** — `proven`, `not-reproducible`, `inconclusive`.
`inconclusive` is not a soft `proven`: a check that never ran, timed out, or failed
for its own reasons proves nothing, and the record says which happened.
