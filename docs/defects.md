# Defect register

Every known defect, or class of defect, that is not yet fixed. One row per item.

The detail under the table says what happened, what it costs and what fixes it.
A defect that ships is a patch release, not a backlog item
(`plans/RELEASE-CADENCE.md`). The status column is therefore a commitment rather
than a label.

| # | Defect | Where | Severity | Status | Owner |
|---|---|---|---|---|---|
| D-001 | A failed analysis read as a clean one (the false-clean class) | `src/scanners/` | Defect — product claim | Closed | 1 |
| D-002 | `unreachable` read as "no route exists" rather than "the graph found none" | `src/graph/`, `src/judge/` | Risk — absence claim | Accepted risk | 2 |
| D-003 | A stale comment describes the graph as unlanded | `src/judge/protocol.ts:27` | Question — documentation | Closed | 2 |
| D-004 | Two files import modules that do not exist and nothing loads them | `src/db/persistence.ts:2`, `src/api/dashboard-real.ts:3` | Defect — dead code with a broken import | Closed | 5 |
| D-005 | Six directories contain unwired scaffolding | `src/security/`, `src/monitors/`, `src/services/`, `src/ci/`, `src/performance/`, `src/integrations/` | Risk — claims we cannot back | Open | per module |
| D-006 | The default coverage measures six units and floors five; nothing measures the rest, and the graph has no floor | `vitest.config.ts:28-52`, `vitest.audit.config.ts` | Risk — silent regression | Open | 2 |
| D-007 | The README asserted test counts and a badge no command produces | `README.md` | Question — unsupported claim | Closed | 7 |
| D-008 | `src/performance/batch-scanner.ts` is a scanner-shaped stub returning no findings | `src/performance/batch-scanner.ts:16` | Defect if adopted — false clean | Closed | 7 |
| D-009 | The README source tree lists a directory that does not exist and describes four modules as something they are not | `README.md:168-216` | Question — unsupported claim | Closed | 7 |
| D-011 | A suppressed finding left no record: the scan dropped every rule application | `src/orchestrator.ts`, `src/contract/normalise.ts` | Defect — silent narrowing | Closed | 1 |
| D-012 | The fixture-capture merge that preserves other tools' versions has no test | `scripts/capture-scanner-fixtures.mjs:271-281` | Risk — a capture can drop a version silently | Open | 1 |
| D-014 | A call site the graph could not bind read as `unreachable` | `src/graph/build.ts`, `src/graph/trace.ts` | Defect — an absence claim with no analysis behind it | Closed | 2 |
| D-015 | The HTTP server ran scans with no code graph, so every scan it accepted analysed nothing | `src/server.ts`, `src/orchestrator.ts` | Defect — every reachability state silently absent | Closed | 2 |
| D-016 | Container coverage was read from trivy detecting an OS rather than from packages matched, so an image with no package database read as clean | `src/scanners/trivy.ts` (`accountForContainer`) | Defect — false clean | Closed | 1 |
| D-017 | A check with no fixture is a claim, not a control: twelve checks answered `passed` on resources they never read, six of them through two earlier reviews | `rules/iac/`, `tests/iac/fixtures.test.ts` | Defect — false clean | Closed | 4 |
| D-018 | One rule id declared in two packs was counted twice or dropped once, and nothing said which: the same tree scored 38 findings apart | `rules/first-party/python.yml`, `rules/python-web/python-web.yml` | Defect — a published number that depended on how the packs loaded | Closed | 1 |
| D-019 | Two sources that report one rule id reported one match twice, because the adapter treated the pack as part of the finding's identity | `src/scanners/opengrep.ts` (`claimGroups`), `src/contract/normalise.ts` | Defect — inflated counts | Closed | 1 |
| D-020 | A file was counted as a scan candidate, judged by nothing and named nowhere: a `.tfstate` was invisible to the walk and an IAM policy document reached no result list | `src/iac/scan.ts` (`isCandidate`), `src/iac/parse.ts` (`frameworkOf`), `src/iac/iamPolicy.ts` | Defect — a tool that succeeds and judges nothing | Closed | 2 |
| D-021 | A lookup answered from a partial view: a qualified name lost the segment that identified it, and a method two classes claimed was settled by arrival order | `src/graph/build.ts` (`cppMethodOn`, `cFamilyCall`), `src/graph/parse/c.ts` (`functionName`) | Defect — a proven sink read `reachable: false` and an uncalled one read `exploitable` | Closed | 2 |
| D-022 | A submodule was recorded as a fixed word, so two commits pinning different submodule object ids indexed identically and a pair the check refuses to judge exited green | `src/ci/git.ts` (`treeEntries`) | Defect — a weakened check | Closed | 7 |
| D-023 | The startup budget is a fixed 350 ms, so the test fails for the machine it runs on | `tests/performance/scan-budget.test.ts` (`BUDGET.startup`) | Risk — a regression test that reports the hardware | Closed | — |
| D-024 | A sink inside a JVM constructor answers `not_analysed` in Java, Kotlin and Scala, because `new X(...)` is never bound to X's constructor | `src/graph/build.ts` (`resolveCall`), `src/graph/trace.ts` | Defect — a reachable sink read as undecided | Open | 2 |
| D-025 | An entry point or a binding decided from a name instead of from evidence: `main` by its name, a Play controller by a suffix, a package function by a simple name, a companion by its receiver text | `src/graph/parse/jvm.ts`, `src/graph/parse/kotlin.ts`, `src/graph/parse/scala.ts`, `src/graph/build.ts` (`packageFunction`, `companionOwner`) | Defect — an invented attack path | Closed | 2 |
| D-026 | A second path to an answer was never tested against the cases the first refuses: a registration lent across namespaces, and a delegate receiver read down one dot-segment | `src/graph/build.ts` (`csServiceEntries`, `csServiceClass`), `src/graph/parse/csharp.ts` (`delegateInvocation`) | Defect — a call placed on a real but wrong class, and a sink denied as `unreachable` | Closed | 5 |
| D-027 | A process entry that only one of its shapes was read for: a Kotlin `fun main()` with no argument array and Scala 3's `@main def` were dropped, so the function the runtime runs first was reached by nothing | `src/graph/parse/kotlin.ts` (`recordMain`), `src/graph/parse/scala.ts` (`recordMain`) | Defect — reachable code read as unreachable | Closed | 2 |
| D-028 | `.gitignore`'s `coverage/` matched any directory of that name at any depth, so `src/coverage/census.ts` was invisible to git while the import that needs it was committed — the same shape that kept `/ui` out of v0.3.0 | `.gitignore:13` | Defect — a module missing from every commit that needed it | Closed | 5 |
| D-029 | Two files on `main` carried committed merge-conflict markers, so `NOTICE` was missing either the rule-source section or the container-database section, whichever side a reader's tooling kept | `NOTICE:197`, `docs/defects.md:34` | Defect — a licence notice that depends on which side of a conflict you read | Closed | 4 |
| D-030 | Four dashboard figures were not read from the data they describe: two endpoints answered constants for every request, one latency was computed from an event count, and a missing risk score read 50 with "no significant risk factors detected" | `src/app.ts:354`, `src/app.ts:365`, `src/api/dashboard.ts` (`avgLatencyMs`, `riskScore`) | Defect — a dashboard reading as measured where it is fixed | Closed | 5 |
| D-031 | A rule that fired on the fix: the Go, Ruby and PHP packs reported `exec.Command` with an argument list, `system` with separate arguments, `escapeshellarg`, `basename` and a `json` decoder as the vulnerability they remediate | `rules/first-party/{go,ruby,php}.yml` | Defect — seven findings on six safe twins | Closed | 1 |
| D-032 | A day with events can read as a day without them: the timeline groups by `DATE(created_at)` in the session's zone and fills its series under a UTC key | `src/api/dashboard.ts` (the timeline route) | Risk — a false zero in a series | Closed | 5 |
| D-033 | Availability was read from `docker version`, so a host that answers and cannot apply cgroup limits turned its own refusal into the finding's `reason` | `src/verify/sandbox.ts` (`sandboxAvailable`) | Defect — the host's failure recorded as the code's verdict | Closed | 3 |
| D-034 | An `inconclusive` record dropped the reachability answer the verifier had already asked for, so a graph that said `analysed, reachable: true` reached the caller looking like a graph nobody asked | `src/verify/verifier.ts` (`inconclusive`) | Defect — evidence asked for and then discarded | Closed | 3 |
| D-035 | Two common Express shapes were invisible to the TypeScript parser: a sink with a call chained onto it had no sink, and a route registered with a handler factory had no entry | `src/graph/parse/typescript.ts` (`collectRefs`, `recordRoute`), `src/graph/build.ts` (`entryPointsFor`) | Defect — reachable code answered `not_modelled` and `unknown` | Closed | 2 |
| D-036 | A method called on a call's result, `readFile(p).then(cb)`, counted as a call through a value, and a function handed by name to a library call, `rows.forEach(processRow)`, had no edge | `src/graph/build.ts` (`isDynamic`, the call-edge loop), `src/graph/parse/typescript.ts` (`calleeText`, `recordCall`) | Defect — one promise chain left every absence claim `unknown`; a callback's sink read as `unreachable` | Closed | 2 |
| D-037 | A method on an array literal, `[...xs].sort()`, or on an element, `table[k].indexOf(x)`, counted as a call through a value | `src/graph/build.ts` (`isDynamic`), `src/graph/parse/typescript.ts` (`callChainText`) | Defect — such a site in reachable code left every absence claim `unknown` | Closed | 2 |
| D-038 | A method on an object built on the spot, `new Date().getTime()`, counted as a call through a value; and `'a' + config.get<T>(k)` lost its callee, its sink and its left operand to a tree-sitter misparse | `src/graph/parse/typescript.ts` (`callChainText`, `typedCallSplit`), `src/graph/build.ts` (`chainHeadIsLibrary`, `resolveCall`) | Defect — sites left every absence claim `unknown`; a sink in a typed call after an operator was never recorded | Closed | 2 |
| D-039 | Express's `next()` counted as a call through a value, and middleware from a factory without a path, a factory called as a method, an arrow-returning factory, a second handler and `app.route(path)` had no entry | `src/graph/parse/typescript.ts` (`recordRoute`, `factoryName`, `processFunction`), `src/graph/build.ts` (`isRouterContinuation`, `resolveMemberName`) | Defect — every Express absence claim `unknown`; a sink in unregistered middleware answered `unreachable` | Closed | 2 |
| D-040 | A destructured parameter was dropped from the parameter list, so every later parameter took the wrong argument | `src/graph/parse/typescript.ts` (`extractParams`) | Defect — a constant argument read as tainted: a false `exploitable` | Closed | 2 |
| D-041 | A scanner's failure reason is unbounded: a `PartialParsing` error on a C file exceeds the contract's 2,048-character reason limit, so the scan writes no document | `src/scanners/opengrep.ts:631` (`describeErrors`), `schema/findings-2.schema.json:2027` | Defect — a scan that ran and produced no document | Closed | 1 |
| D-042 | An absent version or licence in the SBOM/VEX path was filled with a guessed default (`0.0.0`, `MIT OR Apache-2.0`, `MIT`, `NOASSERTION`), and lockfile entries with no version were dropped silently | `crates/dtrack-rs/src/lib.rs` (`parse_sbom_document`, `parse_lockfile_to_components`), `crates/arniko-vex-node/src/lib.rs` (`generate_vex`), `src/compliance/sbom/` (`npm.ts`, `others.ts`, `java.ts`, `index.ts`) | Defect — fabricated SBOM/VEX facts | Closed | 4 |

Status vocabulary. **Open** means a fix is owed. **Closed** means fixed and
guarded by a test. **Accepted risk** means documented and mitigated by a stated
reading, with no fix planned.

## D-001 — the false-clean class

Five instances in one batch. Opengrep read a fatal rule error as clean because
the process exited `0`.

Betterleaks and bearer read a lost report as clean. purpleLlama reported
eighteen findings for probes nothing answered. A scan where no scanner completed
printed an empty findings list.

Fixed by `src/scanners/execution.ts` (one decision, five rules) plus
`signals.ts` (one declaration per tool).
`tests/scanners/false-clean-contract.test.ts` drives every CLI adapter through
each adversarial shape. `checkedNothing` in `src/cliOutcome.ts` works at the
scan level.

Closed because the guard covers a tool that is added later by declaring its
signals. The guard does not depend on remembering to write another test.

### The recurrence, named

D-001 has now happened three times, in three unrelated files. D-013 is the
third. The three are an adapter that never found the input, a graph that
answered from a missing edge, and a feed whose truncated file was read as
"nothing is exploited". The shapes differ and the mechanism is the same.

**A function that could not do its work returns the same value as a function
that did its work and found nothing.** The author is never careless. Each time
the empty path is the one they did not run.

Care is not what stops it. A signature that cannot express the empty case does.
Return a status alongside the value.

That way one answer says "I could not read the tabular input". The other says "I
read it and it lists nothing", and the two are different types.

`src/feeds/types.ts` does that with `FeedState`, and `src/scanners/execution.ts`
does it with a five-rule decision. An adapter author reading this before writing
the test should ask one question: **what does my parser return when the
underlying thing is broken**. If the answer is the same value it returns for a
genuinely empty result, the defect is already written. The test is about to
assert it.

## D-013 — a feed that fails to parse, read as a complete answer

The exploit feed layer's first version reached band `none` — factor 0.3,
`provenance: measured` — with KEV readable and the EPSS file truncated. The CVE
it scored is one the whole EPSS file scores 0.912.

The module's own docstring said `none` requires both feeds, and the design
document said it. `tests/feeds/catalog.test.ts` asserted the wrong behaviour, so
the test passed on the defect. An independent reviewer found it by truncating a
real file on disk and reading the band.

Fixed by making `none` unreachable unless both snapshots are usable. An EPSS
outage is `unknown` with the reason. Guarded by `tests/feeds/catalog.test.ts`
(all sixteen feed-state pairs) and `tests/scoring/exploitFeeds.test.ts` (four
situations, four numbers). Closed.

## D-002 — an absence claim from an incomplete analysis

59% of repo-internal calls in the measured repositories are unresolved. A
function behind an unresolved edge is therefore counted `unreachable` whether it
is or is not. This is accepted as a documented risk rather than fixed. The graph
states it in `src/graph/README.md`.

There, `unreachable` is 'the graph found no route', not 'no route exists'. The
reason string carries the same distinction. The contract maps the graph's answer
to `unreachable` only from a completed analysis. Reversing the risk needs a
binding layer whose proposals are verifiable (ADR-0004).

## D-003 — a comment that outlived the code

The comment at `src/judge/protocol.ts:27` says the default reachability provider
refuses. The reason it gives is that "the graph spike has not landed". It has:
`src/graph/provider.ts` implements the seam and `openScanGraph` wires it into
the scan.

A reader who trusts the comment would design around a refusal that no longer
exists. One-line fix; listed because documentation that contradicts code is how
a decision gets re-opened.

**Closed.** The comment now says the default provider refuses because no
reachability provider was supplied. `src/orchestrator.ts` wires `openScanGraph`
into the scan, and `tests/scoring/reachabilityWire.test.ts` holds the wiring.

## D-004 — dead files with broken imports

`src/db/persistence.ts:2` imports `./gateway/services/neon`, and
`src/api/dashboard-real.ts:3` imports `../db/helper`. Neither module exists in
the tree. Both imports are hidden from the typechecker by `@ts-ignore`, and no
file in `src/` or `tests/` imports either module. Loading one would throw at
import time.

They are dead, not disabled. Fix is deletion as part of the post-release
restructuring (ADR-0010), or wiring them with a test that proves the path.

**Closed.** `src/api/dashboard-real.ts` is deleted. `src/db/persistence.ts` is
the orchestrator's lazy persistence import (`src/orchestrator.ts`) and its
imports resolve. `tests/honesty/source-integrity.test.ts` fails on any relative
import under `src/` that names no file.

## D-005 — unwired modules

`src/security/sif.ts`, `src/security/dast-authorization.ts`,
`src/security/tool-attestation.ts` and `src/monitors/` (eBPF analyzer and
loader, runtime governance) have no production importer. Nor do
`src/services/lightningBilling.ts`, `src/ci/github-action.ts`,
`src/integrations/alerts.ts`, `bucky-mesh.ts` and `githubActions.ts`.

Some have tests that drive them directly. That shows the code works but not that
the product uses it. The department rule is wire or delete
(`docs/ownership.md`); until one happens, no release note may describe them as
features.

## D-006 — coverage that stops at six units

**Partly addressed:** `vitest.audit.config.ts` and `pnpm coverage:audit` now
measure every file under `src/` with no floors. The audit in `docs/testing.md`
is therefore reproducible in one command. Two things remain open. The default
instrument, `pnpm test:coverage`, still sees six units.

The floors are also missing for `src/graph/`, `src/scoring/`, `src/verify/` and
`src/api/`.

`coverage.include` in `vitest.config.ts:28` lists `src/scanners/`,
`src/orchestrator.ts`, `src/graph/`, `src/contract/`, `src/judge/` and
`src/context/`. `pnpm test:coverage` therefore reports nothing at all for
`src/api`, `src/auth`, `src/db`, `src/observability`, `src/mcp`, `src/scoring`,
`src/verify` and the rest. A module outside that list can lose every test it
has. The coverage command will not notice.

Of the six that are measured, five carry a floor (`src/scanners/` 78,
`src/orchestrator.ts` 89, `src/contract/` 90, `src/judge/` 92, `src/context/`
78). `src/graph/` carries none. The comment in the config says the number has to
come from the runner rather than a local measurement.

A full-tree measurement now exists (`docs/testing.md` records 80.9% lines for
the graph). The floor can be set as soon as a runner's figure confirms it. Until
both gaps close, the audit has to be re-measured by hand with a temporary
config. That is how the current table was produced.

## D-007 — a badge that asserted a number (closed)

`README.md` showed "Tests: 149/149 passing", and two further static counts.
Those were "77 TypeScript files, ~19,900 lines, 149 tests passing" and "pnpm
test # 56 tests passing". The tree actually holds 147 TypeScript files and
39,717 source lines (`git ls-files 'src/**/*.ts' 'src/*.ts' | xargs wc -l`).

The suite reports 1,123 passing with 41 skipped once `dist/` and the native
addon are built. It reports 1,106 passing with 50 skipped without them. The
denominator moves with the build.

All three are gone: the badge is removed. The totals line and the development
block now name the commands that print the numbers.
`tests/docs/agent-system.test.ts` fails if a static test count or a tests badge
returns to the README. Closed because reverting it fails a test.

## D-008 — a stub shaped like a scanner

`src/performance/batch-scanner.ts:16` is `const findings: Finding[] = []; // run scanners here`.
Its `scanBatch` returns a result per repository with an empty finding list and
no error. It is unwired today, which is the only reason it is not a shipped
false clean. If it is ever adopted as-is, it is D-001 with a progress bar.

**Closed.** The stub is deleted. A future batch runner calls `ArnikoOrchestrator`
instead of cloning and returning an empty list. `tests/honesty/source-integrity.test.ts`
fails on a run-scanners-here placeholder under `src/`.

## D-016 — coverage read from the artefact, not from the work

The first version of the `--image` coverage rule asked whether trivy had
reported an operating system. Trivy sets that field from an `os-release` file
alone. An image built `FROM scratch` with alpine's `/etc/os-release` has no
package database and no packages in it.

Trivy reported an OS, wrote a result row, matched nothing, and exited 0. The
scan called the image clean and exited 0 with it.

An independent reviewer built that image and ran the scan. The fix reads trivy's
own `pkg_num` and its `No OS package is detected` warning. A run that cannot
show a package count never reports the axis as covered.

The first fix refused the whole scan, which was also wrong. A distroless image
still has a filesystem, and throwing away the analysis that did happen is its
own kind of dishonesty. The axis is now `not_applicable` with its reason. The
run completes with the rest of what was read.

The same shape appeared twice more in the same function. A distribution version
that no feed covers logs `repository=""` beside a package count above zero.
Packages were read and nothing was compared against them.

`TRIVY_QUIET=true` removed the count the rule parses. Both are refused now, and
the log level is pinned on the command line.

The class is wider than this adapter. D-013 was the same defect in the exploit
feed layer, where a truncated EPSS file scored as a complete answer. The rule
both rows teach: read the evidence that the work happened, never a label that
usually accompanies it.

Guarded by `tests/scanners/trivy-image.test.ts`, which fails if the rule keys on
`Metadata.OS` again. The no-feed test beside it guards the same rule.

## Adding a row

Every row needs the file and line, the severity as one of defect / risk /
question, and an owner. A row without a location is not admissible: "if you
cannot point at code, do not report it" (`CREW.md`). Closing a row means the fix
is in the tree **and** a test fails if it is reverted. Say which test in the
row's detail.

## D-009 — the README's tree of `src/`

The block at `README.md:168-216` names `dashboard/`, which does not exist under
`src/`, and describes four modules as something they are not. It describes
`middleware/` as "Auth, rate-limit, logging", which is the prompt shield. It
describes `security/` as "auth, CSRF, SAST", which is an intent firewall and two
unwired helpers.

It describes `exporters/` as "SARIF, JUnit, JSON, SIEM", which is the agent
report and SARIF. It describes `ci/` as "GitHub Actions + GitLab CI", which is
one GitHub workflow generator, unwired. It also omits `graph/`, `verify/`,
`contract/`, `judge/`, `context/`, `mcp/`, `observability/`, `auth/` and
`audit/`. The README rewrite is queued as its own change.

This row exists so the block is not mistaken for a description of the tree until
then. It also records that the fix is made once, against the merged layout,
rather than twice.

**Closed.** The README no longer carries a tree of `src/`. Its links, language
count and Node floor are checked against the tree by
`tests/docs/truth-claims.test.ts`.

## D-011 — a policy that narrowed without a record (closed)

`applyRules` returned `PolicyOutcome.applied`, one entry per rule that matched,
and `src/orchestrator.ts:1001-1002` spliced the surviving findings back and
dropped it. A policy that suppressed forty findings therefore produced a
document identical to a scan that only ever found the remainder. That is the
narrowing the glossary forbids, by configuration rather than by parser. An
`escalate` had no provenance either.

Closed by ADR-0012. The scan result carries the applications. The scan row keeps
them in its existing `metadata` JSONB, so the record survives a reload. The
contract document carries an optional `policy` block with one entry per rule and
the recomputed totals.

The validator rejects a rule that matched nothing and a total that disagrees
with its rules. `tests/orchestrator-policy.test.ts` asserts the applications on
a filtered scan and fails without the plumbing. `tests/contract/policy.test.ts`
covers the document, the ordering and the two refusals.

## D-012 — a capture that can forget a version

`scripts/capture-scanner-fixtures.mjs` merges the new `versions.json` into the
existing one. That way capturing one tool on a laptop does not forget the
others, and nothing tests that merge. A regression there is silent in the worst
way.

The fixtures still replay, but the versions file no longer says which binary
produced which capture. `tests/fixtures/output/` is the evidence every parser
test rests on.

## D-014 — an unbound call read as an absence

`resolveBindings` recorded an unresolved call site only when the callee's *name*
was one the repository defines. `runner(ref)` after `runner = install_from_ref`,
`HANDLERS[kind](x)`, and `dispatch(fn)` calling `fn(cmd)` are all calls through
a value. None of them has such a name. Those sites were recorded nowhere,
`Tracer` found no candidate that could have reached the sink, and it answered
`unreachable`.

That is a statement about the absence of a route. An analysis that had not
looked at the only call site that mattered printed it. On a Reachy Mini tree
this turned a CWE-78 that `arniko verify` then proved by execution into
`unreachable` from `arniko scan`.

Invisible for the same reason as D-015. The case that failed was the one no
fixture held. Every graph fixture put the source and the sink in functions
joined by a resolvable call, so the unresolved branch was exercised.

`tests/graph/reachability.test.ts` already covered a two-candidate name. The
no-name-at-all branch had never been constructed. A fixture with an aliased
callee, written when the unresolved-edge handling was added, would have failed
in one assertion.

Fix: those sites are recorded with no candidate. One of them in code an entry
point reaches makes every absence claim unsupportable. The answer is
`not_analysed`, with the sites named.

`RESOLVER_VERSION` 4 → 5. An index built before this has no such rows, and it
would keep answering from an open reachable set. The test rewrites a v4
signature and asserts the rebuild re-derives and the answer changes.

The first fix closed three shapes and missed four. An independent review of the
merged range found each one by construction rather than by reading. They are the
same defect in different places, and all four are now fixtures in
`tests/graph/open-sites.test.ts`:

- A parenthesised callee was read as an immediately-invoked function, so
  `(table[k] ?? fallback)(x)` left no row at all. The test was on the callee's
  first character, not its shape. `RESOLVER_VERSION` 5 → 6, because version 5
  wrote no row for those sites.
- An unresolved site with a candidate protected only the function it named. A
  sink one call below the candidate — `inst.run(...)` into `Runner.run` into
  `execIt` — read `unreachable`. The site now protects the candidate and
  everything the resolved graph reaches from it.
- A dynamic call in module-level code was recorded against the module function
  and then discarded at read time, because the module function was never in the
  reachable set. Module bodies of reached files are now seeded, which also fixed
  a wider case: a sink in module-level code read `unreachable`, although
  importing the file runs it.
- A provider that threw while being constructed failed the whole scan and
  discarded its findings, because `captureScanReachability` built the graph
  outside the `try` whose comment promised the failure was logged.

One state changed with the module-body seeding and it is not a regression. A
line in the module body of a file the program reaches now answers `reachable`
rather than `not_modelled`. The module runs on import. `not_modelled` still
answers for a line the graph cannot place on any entry's call path.

## D-015 — the server nobody tested with its own construction

`src/server.ts` built its orchestrator with a scanner map and no `graph`, and
`captureScanReachability` returns `undefined` when there is none. A scan
accepted over HTTP recorded no reachability. Every finding's reachability factor
was the assumed 0.5, and HTTP is the only way the testbed image starts one. The
image's own e2e suite could not see it.

It constructs `ArnikoOrchestrator` itself, with `openScanGraph` passed in
correctly. It reads the contract document from the graph it opened rather than
from the scan the server ran. Two constructions, and only the test's was
exercised.

The test that would have caught it builds the orchestrator the way the server
does. It asserts that a scanner finding's reachability factor is `measured` with
`graph:` evidence. `tests/server-graph.test.ts` does exactly that. On the
pre-fix tree it fails with `expected 'assumed' to be 'measured'`.

The third case in that file is a guard, not evidence for this entry. It records
no reachability for a target with no source tree. The pre-fix server, which
opened no graph at all, satisfied it too. The second case is the evidence.

Fix: `graphFor(target, targetType)` on the orchestrator, and `graphForScan` in
`src/server.ts`. That is a provider for repository targets and none for
containers and models. A container has no source tree to graph.

## D-016 — a check that passes on a value it never read

The IaC pack's first 63 checks, reviewed before merge, held seven defects of one
shape. The check reported `passed` about an attribute nobody looked at. The
reviewer found all seven in one pass. Each was a different route to the same
answer.

| Route | Where | What the check reported |
|---|---|---|
| A wildcard over an object | `src/iac/policy.ts` `attributeValues` | `policy.*` over `{ Statement = […] }` yielded no values while leaving `missing: false`, so both IAM wildcard checks never fired |
| Absence read as safety | `rules/iac/terraform.yml` Kinesis and GCP firewall | AWS leaves a stream unencrypted and GCP gives a firewall every source when the attribute is omitted; both passed |
| An empty operand | every `not_*` operator | `[].every(…)` is true, so a negative operator over nothing is a pass |
| A correlation across entries | `rules/iac/cloudformation.yml` `ARNIKO_CFN_SG_OPEN_SSH` | `FromPort` and `CidrIp` were read against different ingress entries, so a correct group failed and a wrong one could pass |
| The wrong resource type | `resources/iac/cloudformation.yml` `ARNIKO_CFN_S3_BLOCK_PUBLIC` | every bucket policy failed a condition on a bucket's public-access block |
| A file silently outside the walk | `src/iac/scan.ts` | a Pod in `pod.json` and everything under `charts/` left no trace, so `files: 2, resources: 1` looked complete |
| The wrong denominator | `src/scanners/arnikoIac.ts` | the false-clean guard keyed on `files`, so one `package.json` made a scan `completed` with nothing in it |

The class generalises past IaC. Any rule engine that answers "no violation
found" has the same three ways to lie. Either it never resolved the path, or it
treated a missing value as a safe one. The remaining route counted a file it did
not read as one that passed.

What makes it detectable is that every route produces the same empty input. So
the guard is a question asked at the point where the answer is produced: is this
attribute absent, or is it unreadable? `attributeValues` now returns `opaque`
beside `missing`. A path that descends into a scalar answers `unknown` rather
than passing.

What makes it not recur is a schema field. Every leaf with a negative operator
must decline to guess. It takes `when_missing: pass` where the provider default
is the secure value, and `when_missing: fail` where the default is the
vulnerability.

`tests/iac/absence.test.ts` holds that field to its answer. It walks every leaf
whose operator passes on a missing attribute. It skips the ones under a `not`,
because the negation inverts what absence means.

It fails if any of them is silent. It also fails if one disagrees with the
absence fixture its check ships, or if the walk finds fewer than sixty such
leaves. D-017 is what put a fixture behind that.

The two checks that need `fail` are `ARNIKO_TF_KINESIS_ENCRYPTED` and
`ARNIKO_TF_GCP_FIREWALL_OPEN`. The third is `ARNIKO_K8S_DEFAULT_NAMESPACE`,
where an absent namespace is assigned `default` by the API server.

## D-017 — a check with no fixture is a claim, not a control

The pack went from 63 checks to 404. The first thing that happened when every
check got a fixture was twelve defects in checks already merged. Six of the
twelve had passed earlier review. Nothing had ever handed the pack a resource it
was meant to fail.

The defects were real answers about nothing:

| Check | What it reported |
|---|---|
| `ARNIKO_CFN_SG_OPEN_SSH` | `passed` on a security group open on every protocol from every address, because the parser records `-1` for that rule and the check excluded only port 22 |
| `ARNIKO_TF_SG_OPEN_TO_WORLD` | `passed` on TCP 0–65535 from `0.0.0.0/0`, and its own safe fixture certified that shape |
| `ARNIKO_TF_S3_BLOCK_PUBLIC_ACLS` | `passed` a public access block with all four flags false, because it accepted the block's existence |
| `ARNIKO_TF_S3_VERSIONING` | `passed` a versioning resource whose status was `Suspended` |
| `ARNIKO_K8S_NETWORK_POLICY_ALLOW_ALL_*` | `failed` the explicit deny-all, the one NetworkPolicy shape that is safe |
| `ARNIKO_TF_RDS_PUBLIC`, `ARNIKO_TF_EKS_PRIVATE_ENDPOINT` | read the provider default backwards in both directions |

This is D-001's shape in a new place. An adapter that reports `completed` when
it read nothing gives the same answer as a check that reports `passed` when it
read nothing. The empty path and the clean result share a value.

The guard is a directory per check under
`tests/fixtures/iac/pack/<framework>/<ID>/`. It holds three files: the violation
it must fail, the compliant twin it must pass, and the absence case.
`tests/iac/fixtures.test.ts` runs all three and refuses a check that has no
directory.

The absence case is named for the answer it asserts. It is `absent` where the
provider default is the insecure value, and `absent-safe` where it is the secure
one. That way the check's belief about the default is readable rather than
buried in an operator.

It catches the shape rather than the instance. Renaming one check's attribute
path to a typo makes the suite fail with "on the vulnerable case: expected
'passed' to be 'failed'". So a check that stops reading its resource cannot pass
the gate.

What it does not catch is a check whose condition is wrong in the same direction
as its own fixture. That is what the independent review is for, and it found two
here.

Lesson for the next rule engine: write the fixture with the rule, not after it.
A check that has never seen a violating resource is a claim, not a control.

## D-018 — a rule declared twice is counted twice or dropped once

`arniko.path-traversal.python` was declared in both shipped Python packs with
different bodies. The engine loads a pack per `--config` argument. It treats two
packs differently from one directory holding the same files:

| load | rules | findings on the corpus | published TPR |
|---|---|---|---|
| two `--config` arguments, the product's own plan | 17 | 486, with one line carrying two findings under one id | 56.6% |
| one directory holding copies of both files | 16 | 448, the wider rule gone | 52.7% |

I published the second row as "the default install". It was neither the
default's plan nor a number a user could get. The first row was not right
either: a line counted twice is not two detections.

The lesson is the same one D-014 and D-015 taught in the graph. D-017 taught it
in the IaC pack. An answer nobody can attribute is worse than no answer. Here
the attribution was missing in three places at once.

No pack carried a version in its header, no scan printed the packs it loaded,
and no document recorded them. So a rule could change identity without anything
noticing.

The guards:

- `tests/scanners/rule-ids-unique.test.ts` reads every shipped pack and refuses
  an id declared twice, naming both files.
- `tests/scanners/rule-packs.test.ts` holds every pack to a `# pack:` and `# version:`
  header, so a pack is citable or it fails.
- `arniko scan` prints the packs and versions it loaded, `--fast` included.
  `ruleSets` in the contract document records each pack's id, version, rule
  count, digest and every source that was refused with its reason.
- `arniko benchmark --rules a,b` passes one root per pack, so a published figure
  names the plan it measured rather than a directory that happened to hold it.

What it does not catch is two rule *bodies* with the same meaning under
different ids. Those double-report a line without colliding. That shows up as a
precision loss and not as a failed test. That is why the review reads the
fixtures as well as the ids.

## D-019 — one match, one finding, whichever pack named it

D-018 fixed the instance. The duplicated rule came out of `rules/python-web`,
and `tests/scanners/rule-ids-unique.test.ts` holds every pack the product ships
to a unique id. The adapter was still wrong in the same way for any source we do
not write. Two of those are live today.

The pinned `semgrep-rules` declares `raw-html-format` at two paths, so it
reports every match of that rule twice under one id. That accounts for 109 of
the 119 duplicate rows in the committed `descriptor-with-first-party-python`
result.

An operator who points the scan at two rule directories that overlap gets the
same shape. Both reach `src/scanners/opengrep.ts`. It ran one invocation per
source and appended what each returned.

A result is its rule id, its file, its line and the weaknesses it names. The
pack that reported it is a fact about the result, not part of what the result
is. The adapter now keeps one finding per identity, records every claimant in
`ruleSources`, and takes the strongest severity any claimant gave.

Two guards decide the boundaries, and both came out of an independent review. A
source that reported two matches on a line while another reported one is left
unmerged. Nothing in the report says which of the two the single match is. The
first version of this fix paired them by arrival order.

It attached one match's provenance to the other and lost a finding. The weakness
is compared as a list with one identifier in common. Packs name different
numbers of them for one rule, and equality would leave the pair duplicated.

`tests/scanners/rule-claim-identity.test.ts` drives the operator-directory case
on the real engine, through an artifact path on purpose. Copying the pack to a
second directory is the same input as two packs claiming one id. It needs no
network.

## D-020 — a candidate file that no reader judged

D-001 and D-013 are a tool that could not do its work and said it found nothing.
This is the quieter half. On `be7b200`, `arniko iac` over a directory holding a
`terraform.tfstate` reported `files: 0`. The walk's candidate test named neither
`.tfstate` nor its backup.

The file describing a deployed account was never opened. Its absence was a
number nobody was looking at. An exported IAM policy document did worse, because
it was counted. `files: 2, resources: 0`, with `unreadable: []` and `excluded: []`.

The file entered the denominator, matched no reader, and left through no named
outcome at all. The only signal that it had not been analysed was a zero.

**A file counted as a candidate and judged by nothing is not a clean file.** It
is a file the scan never read, reported in the arithmetic as though it had.

The fix is two readers and one rule. `tfstate.ts` and `iamPolicy.ts` give those
files a shape, and the walk names every candidate that leaves without one.

What the rule does not cover is a file the walk never considered. That is a
`.tfstate` under a name no pattern matches, or a policy saved as `.txt`. Those
stay outside the denominator, which is correct. They are why `counts.files` is
the number to read beside `resources` rather than instead of it.

## D-021 — a lookup that answers from a partial view

Both instances are from the C and C++ extractor. Both were introduced by a fix
rather than by the first version. The class is older than C++. A lookup given
less than it needs answers anyway, and the answer looks like a considered one.

The first. A definition written `int app::Util::copy(...)` recorded its name as
`app::copy`. The declarator's scope field holds the namespace and the class sits
in its name field. So the class fell out of the qualified name.

The lookup for `app::Util::copy` then missed, and the site was read as external
code and left the unresolved list. A `strcpy` one call from `main` came back
`analysed, reachable: false`. The name is now every segment the definition
spells.

The second. Two classes may carry the same simple name — `Http::Client` and
`Grpc::Client` both have `send` — and the method lookup took the first candidate
that matched. That candidate is file order.

With the qualified name now carrying the class, that guess bound the wrong one.
A sink in a function nothing calls read `exploitable`, and the one `main` does
call read `unreachable`.

The lookup takes the exact qualified name. It uses a simple name only when one
class claims it, and returns nothing when two do. A name two declarations claim
is `unknown`, never the first candidate.

The rule, which is not about C++: **a change that makes a lookup succeed can
make it succeed wrongly.** Fixing a miss is where this arrives. A missed lookup
falls back to `unknown`, and a wrongly hit one produces a state.

The same shape has shipped here before, twice in one evening. An allowlist
matched a substring (D-017), and a pack identity was read from whichever source
arrived first (D-019). The test for all three is the same question — what does
the lookup do when two things answer to one name?

`tests/graph/c.test.ts` holds it. The test "binds a class-qualified call to a
method defined in another file, both spellings" fails if the class leaves the
name. The test "leaves a method two classes claim unresolved instead of picking
one" fails if the first-match fallback returns. The second fixture names the
class that sorts *second*, so a fallback cannot pass by luck.

## D-022 — an identity recorded as a fixed word

A git tree records a submodule as a gitlink. That is a mode and the object id of
the commit it pins. The index that `arniko ci` compares two trees by kept the
mode and dropped the id.

It wrote the literal string `submodule` for every gitlink it met. Two commits
that pin different submodule commits therefore indexed identically, and the
comparison found nothing between them.

The consequence is the opposite of a false clean, which is why it is worth a
row. It made a refusing check pass. On `main` a pair of commits whose only
difference is a moved pin reaches the gate as a change nothing could read. The
run exits `3`.

With the fixed word it read as a tree where nothing happened: exit `0`, and
`Gate: passed`. Nobody wrote a wrong finding; the check simply stopped being
able to refuse.

It is D-019 and D-021 again in a third place. An identity was recorded as a word
that described the thing rather than as the value that distinguishes it. So two
different things arrived at one key.

The rule: when an index stands in for content, it holds the id of that content.
It never holds a label for its kind.

The id is kept now, as `gitlink:<sha>`. The census reports a submodule under its
own cause rather than blaming `export-ignore` for it. That blame was a second
wrong sentence about the same file.

`tests/ci/tree.test.ts` holds that two pins compare unequal and that the tree
digests differ. `tests/ci/run.test.ts` holds that a moved pin reaches the gate
as a change nothing read and exits `3`. Both fail with the fixed word restored.
## D-023 — a budget that fails for the machine

`BUDGET.startup` is 350 ms of CLI startup, measured on whatever hardware the
suite runs on. On a 4 GB machine in this crew's fleet, `main` measures 367.5,
404.0, 385.9, 378.4, 370.9 and 369.8 ms across four interleaved rounds. A branch
measuring 396.5, 370.6, 362.2, 366.0, 372.9 and 382.2 ms in the same rounds is
indistinguishable from it. The suite reports a regression either way.

A fixed millisecond budget is a coin flip dressed as a regression test. The
failure does not say "the code got slower". It says "this box is slower than the
one the number was copied from", and the output cannot tell the two apart.

It hides the real signal as well. Two static imports did add about 19 ms of
startup to this branch, and the fixed budget could not say so. A separate
measurement against `main` on an idle machine did.

The fix is to make the budget relative. Measure a trivial `--version` run on the
same machine, in the same minute, and express each stage as a multiple of it. A
ratio survives the hardware, and a real regression moves the ratio.

**Closed.** `tests/performance/scan-budget.test.ts` expresses every stage as a
multiple of that unit and keeps millisecond floors only for a fast box. The fixed
350 ms cap is gone.

## D-024 — a constructor sink is never reachable

A sink written in a constructor answers `not_analysed` in Java, Kotlin and
Scala. The fixture is `public Worker(String cmd) { Runtime.getRuntime().exec(cmd); }`,
reached from a Spring handler that writes `new Worker(cmd)`. It measures
`unknown: the command_exec sink is in Worker.Worker, which no resolved entry point reaches`.
All three languages give the same answer.

The cause is one line. `resolveCall` returns `null` for a callee that starts
`new `. So no call edge ever lands on a constructor, and the constructor's body
is reachable by nothing the resolver knows.

The answer is the safe one: it does not claim clean. It is wrong in the other
direction. The sink is reachable and the state says the question could not be
settled.

The fix is to bind the constructed type to the constructor the package index
already holds, and it changes edges in three languages at once. It needs its own
review rather than a ride on a language pack.

## D-025 — an identity decided from a name

Seven defects in one branch, all found in the same change, all one shape. A rule
decided what a thing *was* from the spelling of a name, and never from evidence
in the file. Each produced an entry point or a binding the source does not
support.

- `main` by its name. `class Cli { fun main(cmd: String) }` became a process
  entry whose printed signature said `main(args: Array<String>)`, a signature
  the source never wrote.
- A Play controller by a suffix. The base test was a pattern, so `extends LegacyBaseController`
  made every method of that class a handler with attacker-controlled parameters.
- A package function by a simple name. `import org.vendor.shellout` fell through
  to the importer's own package and bound our `demo.shellout`, and a caller's
  parameter called `run` bound the package function `run`.
- A companion by its receiver text. `Outer.Companion.hello()` was read as
  `Outer.hello` even when `Companion` was a nested type the file declares.

And two from the same family in the other direction, where the extractor decided
a thing did not exist:

- A Kotlin `init` block and a Scala template-body statement were dropped by the
  member walk. Their sinks vanished, and the tracer then explained the line as
  "the graph has no sink kind for this weakness", which was not true.
- A Kotlin wildcard import was read as a member import, so `import play.mvc.*`
  became the package `play` with a member `mvc`. Every framework check read a
  name the file never wrote.

**An entry point turns a parameter into attacker input.** Deciding one from a
name is therefore how a tool invents an attack path rather than missing one.

The same rule read the other way deletes a sink. That direction is harder to
see, because the line answers with a weaker reason rather than a wrong one.

The test for all of them is one question: what does the rule do when the name is
the only thing that matches? `tests/graph/kotlin.test.ts` and
`tests/graph/scala.test.ts` hold each case, and each fails when its rule is
reverted:

- "does not read a class method named `main` as the process entry"
- "does not read a companion `main` without `@JvmStatic`"
- "does not read a base class whose name merely ends in `BaseController` as
  Play"
- "does not bind an import that names another package even when a local function
  shares the name"
- "does not bind a package function when the name is the caller's own parameter"
- "does not read a nested class named `Companion` as the class that holds it"
- "records an `init` block as the class constructor, not as nothing"
- "records a wildcard import as the package, not as a member import"

One more, one level up: two of the tests written for this branch could not fail,
because a second mechanism bound the same call. A test that passes for a reason
other than the fix is the same defect — a conclusion drawn from something other
than the evidence.

## D-026 — the second path is the untested one

This is D-021 generalised, and it is the fifth incident tonight of a lookup
answering from a partial view. D-021 said the class: a lookup given less than it
needs answers anyway. This says where to look for the next one.

Both instances are in the C# resolver. The first. `csServiceEntries` looked a
service up by the identity of its type.

When that missed, it looked it up by the spelling the registration wrote. The
spelling route exists for a framework interface the repository does not declare,
where a registration is the only evidence there is.

Applied to a type the repository does declare and nothing registers, it returned
a registration for a different type that shared a simple name. With
`App.Alpha.IPainter` and `App.Gamma.IPainter` both declared and one bare
`AddScoped<IPainter, App.Alpha.Painter>()` in the tree, a field typed
`App.Gamma.IPainter` bound `App.Alpha.Painter`.

The edge was real, so the result read `1/1 repo-internal call sites bound`. The
sink in the class the field actually names was denied.

The second. `delegateInvocation` read the first dot-segment of the receiver to
find a delegate field. `Launch(x)` gives the field.

`this._launch.Invoke(x)` gives `this`. `this.Launch(x)` gives `this` too, with
the field in the property.

The two prefixed spellings answered `unreachable` where the bare spelling of the
same call answered `unknown`. So the graph denied a sink it could not decide.

The generalisation: **a resolver with two paths to one answer must be tested on
the cases the first path refuses.** A test written for the primary path passes
for the fallback by construction. Both return the same shape of answer. What
separates them is the case where the primary misses.

That is a type the repository declares and nothing registers, or a receiver
written with a prefix. A fallback needs a condition as sharp as the lookup it
stands behind. The test for it has to start from a miss.

Both fixes are guarded, and each fails on the mutation that removes it:

- "does not borrow a registration from another namespace" fails if the fallback
  is unconditional.
- "still binds an interface the repository never declares" fails if the fallback
  is deleted. It needed a fixture where the registration is the only route
  (`EfStore : StoreBase`, `StoreBase : IExternalStore`), because the first
  version passed for a reason other than the fallback.
- "answers unknown for a delegate reached through `this.`" fails both when the
  prefix is kept and when the property case is dropped.
- "binds the one class that implements it, by the base name its own file used"
  fails when the implementer lookup uses the written type.
## D-027 — an entry point read in only one of its shapes

A Kotlin program starts at `fun main()`. The argument array is optional: the
compiler generates the JVM's static `main(args)` that calls either form. The
extractor recorded only the argument-taking one, on the reasoning that a
no-argument main has no attacker-controlled value to carry.

That reasoning answered a different question than the one the record is for.
Whether a function is an entry point decides reachability; whether its
parameters carry input decides a value path. Keeping the first fact only when
the second was true hid the entry point of any program written in the documented
shape. Scala 3 has the same hole for a different reason.

An `@main def` replaces `def main` entirely, so the extractor never saw it.
There the parameters *are* the command line. The missing entry hid a proven path
along with the reachability.

The answers this produced, both wrong:

- With no other entry in the repository: `not_analysed`, "no entry point was
  found in the 1 file(s) the graph indexed". At least honest about what it did
  not know.
- With any other entry present: `unreachable`, "the sink is in a function that
  no entry point reaches". A definite claim about code the runtime starts, which
  is the shape that matters — it reads as a clean answer.

Found by building a graph over a two-file Kotlin and Scala project from the
built CLI, not by a test. Every fixture in the branch wrote a `main` that takes
the argument array. The tests were written from the rule rather than from the
language. That is the lesson.

A fixture that only exercises the shape the implementation chose proves the
implementation consistent with itself.

Fixed by recording a Kotlin no-argument `main` as a script start, which is an
entry with no tainted parameter. `@main def` is now a `cli` source, whose
parameters arrive from the command line. `PARSER_VERSION` is 8.

An index built at 6 keeps the old record for every file whose SHA did not
change, and would keep reporting the entry as missing. `GRAPH_PROVIDER_VERSION`
is 3, because the tracer's answer for these lines changed. A recorded judgement
has to be re-derivable against the analysis that produced it.

The first cut of that fix was too wide in one place and too narrow in another,
and the review found both with a compiler.

- `fun main()` on an `object` was recorded as the process entry, by the same
  branch that handles the top level. `object Boot { fun main() }` compiles to a
  class whose only `main` is `public final void main()`, so `java demo.Boot`
  answers "Main method not found". The generated `main(String[])` bridge exists
  for the top-level form only, and the rule now says so.
- The `@main` branch rejected every `className`, and an object member has one.
  Scala 3 allows the annotation "either at the top-level, or inside a statically
  accessible object", so that rule dropped the entry of a program the language
  accepts.

The same review found the seed table one step out. A Kotlin or Scala entry was
seeded at TypeScript's request names, so a local called `event` was treated as
attacker input and a file read as a proven injection. Those two languages now
share the JVM list: `request`, `args`, `input`. Four tests fail with the fix
reverted:

- "reads a no-argument `main` as the process entry"
- "reaches a sink inside a no-argument `main` from the entry"
- "reads Scala 3 `@main def` as the process entry"
- "proves a sink reachable from a `@main` parameter, which arrives from the
  command line"
- "does not read a no-argument `main` on an object as the process entry"
- "reads `@main` inside a statically accessible object as the process entry"
- "does not seed a Kotlin local from TypeScript's request names"

Two more guard the other direction and cannot fail on the old code, because the
old code recorded neither shape anywhere. A no-argument `main` on a class, and a
`@main` method inside a class, must stay ordinary methods.

## D-028 — a module the repository could not commit

`.gitignore` carried an unanchored `coverage/`, the ignore rule most
repositories have for the output of a coverage run. Git matches such a pattern
at any depth, so it also matched the two directories this branch created. Those
were `src/coverage/` for the per-scan census module and `tests/coverage/` for
its tests.

`git status` showed a clean tree while `src/api/ui.ts` and `src/orchestrator.ts`
imported `./coverage/census.js`. Committing that work would have shipped an
import with no module behind it, and it would have failed with `TS2307: Cannot find module './coverage/census.js'`.
That is the exact error the v0.3.0 release notes give for why `/ui` was dropped.

The rule is anchored now (`/coverage/`) and the comment beside it records the
failure. The guard is `git ls-tree -r --name-only origin/<branch> | grep coverage/census`.
It reads the ref on the remote rather than the working tree, because the working
tree is what lied.

The class is wider than this one pattern: an ignore rule that names a directory
also names a module somebody will eventually add there.

## D-029 — a licence notice split by a merge

`NOTICE` and `docs/defects.md` were committed to `main` with their conflict
markers intact. In `NOTICE` the two sides were the rule-set licence table and
the container-database position, so whichever half a reader's tooling kept, the
shipped notice was missing the other. One of the two says the vulnerability
database is not redistributable.

The markers are gone and both sections stay. No test reads either file for this,
and none should. The guard is that a conflicted file resolves to a tree that
builds and reads correctly, which is a reviewer's job.

## D-030 — a dashboard that reports numbers it did not measure

The dashboard routes were documented as working before any of them was checked
against its own output. Three of them answer from something other than the rows
they appear to summarise:

- `GET /api/arniko/shield/metrics` (`src/app.ts:354`) and `GET /api/arniko/risk/:userId`
  (`src/app.ts:365`) return literal constants. Every organisation, every request,
  the same zeros.
- `GET /api/arniko/dashboard/shield/summary` computes `avgLatencyMs` from the
  number of events (`Math.min(45 + totalRequests / 1000, 200)`), because no
  latency is stored.
- `GET /api/arniko/dashboard/users/:userId/risk` falls back to `riskScore: 50`
  when `arniko_risk_scores` has no row, and reports "No significant risk factors
  detected" from an empty result.

`website/docs/reference/http-api.md` now says which of these is a placeholder
and which endpoint is unimplemented. The code is unchanged. Removing the two
constant endpoints is a decision about clients that may read them. The risk
default is a decision about what a person's unanswered risk should read as.

## D-031 — a rule that fires on the remediation

Three shipped packs — Go, Ruby and PHP — reported the standard fix for the
defect as the defect. `exec.Command("ping", "-c", "1", host)` is the fix for a
shell injection and was reported as one. `system("tar", "xf", archive, "-C", dir)`
is the fix and was reported.

`escapeshellarg($path)`, `File.basename(name)` and `basename(name)` are the
fixes and were reported. A handler decoding its body with `encoding/json` was
reported as deserialising untrusted data.

Seven findings, on the safe halves of six labelled cases. The cause is one line
of rule design in each pack. The sink was the whole call rather than the
argument that carries the statement.

So a parameterised query and a concatenated one read the same way, and nothing
declared the escape functions as sanitizers. Every one of those findings
recommended, in its own message, the code it was flagging.

A rule that fires on the remediation teaches people to ignore the tool. A missed
finding costs one finding. A false finding on fixed code costs the reader's
trust in every other finding.

The reader who fixed the bug first is the one who learns it. That is why this is
filed as a defect and not as noise.

What would have caught it: the corpus case carries a safe twin of the same code
with the fix applied. The twin is scored. Those packs had fixtures for the
vulnerability and no twin in the same framework. Their negatives were written to
be obviously different, so nothing tested the fix.

`benchmark/corpus/` now carries 42 cases with twins, and
`scripts/language-recall.mjs` counts findings on the twins.
`docs/language-packs-recall.md` publishes them, and
`tests/benchmark/language-recall.test.ts` fails by case name when a caught case
stops being caught. The three packs were replaced at 2.0.0 and report nothing on
any of the 42 safe trees.

The same shape appeared again the same evening in
`tests/benchmark/provenance.test.ts`, which pinned a pack digest no re-run had
refreshed. It appeared in the other direction too, when a stale `dist/` made
three documented `arniko benchmark` flags look missing. A build behind its
source is an artefact describing software that is not there.

`tests/benchmark/documented-flags.test.ts` now reads the commands in the pages
and refuses a flag the option list does not hold. D-021 is the general form: an
answer given from a value nobody read.

**Closed.** Every one of them answers `unknown` now, in the shape a client renders
as a gap rather than a measurement:

- The two endpoints keep their paths and their credential check, and answer
  `status: "unknown"` with a reason naming the route that does hold the data.
  Their numbers are `null`, not zero.
- `avgLatencyMs` is `null` with `avgLatencyReason`, because no latency is stored.
  It is not computed from anything.
- A person with no row in `arniko_risk_scores` reads `riskScore: null`,
  `riskLevel: "unknown"`, no factors and a reason. A stored score of 0 is a
  score, which `|| 50` had also been getting wrong.
- A block rate over zero shield events is `null` with a reason, on both
  `dashboard/overview` and `dashboard/shield/summary`, because 0 of 0 has no rate.

`riskProfileFrom` and `shieldSummaryFrom` in `src/api/dashboard.ts` are pure, so
the arithmetic and the absent cases are tested without a database
(`tests/api-dashboard-unknown.test.ts`). Four mutations of those functions were
run and each failed a test that names it: restoring the zeros, the 50 default, the
invented latency, and the rate from no requests.

## D-032 — a day with events can read as a day without them

`GET /api/arniko/dashboard/timeline` groups rows by `DATE(created_at)` in the
database session's time zone over a `timestamptz` column. It then fills its series
by looking each date up under a key built from `toISOString()`, which is UTC
(`src/api/dashboard.ts`, the timeline route). Where the two zones disagree, the
fill loop writes a zero for a day that has rows. That is the same false-zero class
as D-030.

Found by an independent review of the D-030 fix, which judged it a question rather
than a defect: it predates that branch and was not proven on a running build. One
event inserted near midnight, compared against `SELECT DATE(created_at)` under a
non-UTC `TZ`, settles it. The fix is to group and key in one zone, and to assert it with a fixture row at
23:59. The zone is either the session's or UTC, and both halves of the read use
the same one.

**Closed.** Both halves use UTC: the route selects `to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')`, starts its window at UTC midnight, and fills UTC dates. `tests/api-dashboard-timeline.test.ts` runs the route against PGlite with `SET TIME ZONE 'Asia/Kolkata'` and an event at 23:59 UTC the day before; it lands on its UTC day instead of zeroing that day.

## D-033 — a host that could not run the sandbox reported it as a finding that could not be proven

`sandboxAvailable()` (`src/verify/sandbox.ts`) answered from `docker version`.
That is true on a host whose cgroup cannot take the limits a container needs, and
a nested container in a threaded cgroup is exactly such a host.

There the daemon answers and every run fails at container start, with
`docker: Error response from daemon: failed to create task ... OCI runtime create
failed`. The verifier recorded that string as the finding's `reason`.

A reader therefore saw a finding the host could not prove, worded as a finding
that failed. On the release host on 2026-11-26, 36 of 39 failing tests were that
string, and not one of them was about the code under test.

Found while chasing those failures. One container started with the sandbox's own
limits settles availability in about a second. A refusal is now reported once, as
`no sandbox available: ...`, and every finding records it as `inconclusive`
(decision 0025). A host with no local image to start answers yes, because nothing
there can prove otherwise.

## D-034 — an inconclusive record dropped the answer it had already asked for

`src/verify/verifier.ts` asks the code graph for reachability once, before
anything else, and carries the answer into two records: the veto record for a
finding the graph found unreachable, and the final record. Every other
`inconclusive` return dropped it.

So a record whose graph answer was `analysed, reachable: true` reached the caller
without it, and a reviewer could not tell that answer from a graph nobody asked.
The case that surfaced it was D-033: the graph had answered, the sandbox had not,
and the record kept only the second.

`tests/verify/verifier.e2e.test.ts` asserted the opposite twice, at the cases that
name the graph's contribution, and both failed. The `inconclusive` helper now
attaches the reachability result to every record it produces (decision 0026). A
graph that answered `unavailable` adds nothing, as the proof path already behaved.

## D-035 — Express code a request reaches answered as if no graph had looked

A scan of OWASP Juice Shop on 2026-12-03 reported 238 findings and none of them
`reachable`, although the application exists to be injectable. Two parser gaps
caused it, and each was enough on its own.

A call made on the result of another call lost the inner call. In
`models.sequelize.query(sql).then(cb)` the parser recorded `.then` and walked its
arguments, but never the expression it is called on. The query was not recorded,
so the line had no sink and the finding answered `not_modelled`. The same gap
dropped the call edge in `lookup(id).then(cb)`.

A route registered with a handler factory had no entry. Juice Shop registers
every route as `app.post('/rest/user/login', login())`, where `login` returns the
handler. Only a function literal or a bare name counted as a handler, so the
graph found 10 entry points in an application with well over a hundred routes.
The handler closures were reached by nothing.

`tests/graph/express-factories.test.ts` holds nine cases. Eight failed on the
code before the change each covers, on Linux. The ninth is a guard that an
unresolvable factory invents no entry.

The parser now walks a call receiver that is itself a call. It marks a function
literal written in a `return` statement with the function that returns it
(`FuncRec.returnedBy`). A factory call by name in a route with a path records
`handlerFactory`, and `entryPointsFor` makes the returned literals the entries.

A wrapper that holds both a factory call and a named handler,
`validate(rules(), handleRun)`, keeps `handleRun` as the handler.
`RESOLVER_VERSION` is 14, `PARSER_VERSION` 11 and `RECORD_VERSION` 7.

The first version of this fix bumped only the resolver, and review caught it. A
resolver bump re-derives the graph from the stored parse rows, which are reused
by SHA. So an index built before the fix kept rows with no inner call, no
`returnedBy` and no factory route. The test that shows it writes those rows back
with the old versions, and asserts the next incremental build reparses them.

What is still not read: a factory called as a method (`routes.login()`), a
factory that returns a function by name rather than a literal, and `app.use(x())`
without a path.

## D-036 — One promise chain made every absence claim in a JavaScript tree unknown

After D-035, a scan of OWASP Juice Shop found 246 call sites in reachable code
that the graph read as calls through a value. Most were a method called on a
call's result: `readFile(p).then(cb)`, `res.status(400).send(x)`. One such site
in reachable code makes every `unreachable` in the repository unsupportable.

The parser recorded the source text, arguments and all, as the callee. That is
not a dotted name, so `isDynamic` treated it like `handlers[kind](x)`. The parser
now writes such a callee as `readFile(…).then`, a receiver and a method.

`isDynamic` judges it by the chain's first call. When that call is library code
by the rule a plain call is judged by, the method is external, as `res.send` is.
When it could be repo code, a method name the repository defines keeps the site
open. `.call` and `.apply` on a returned value stay calls through a value.

Removing those sites exposed a second defect, older than the first. A function
handed by name to a call the graph does not place had no edge. So in
`rows.forEach(processRow)` a sink in `processRow` answered `unreachable`. The
open sites had been hiding the same gap behind every `.then(processRow)`.

The TypeScript parser now records such arguments as `fnArgs`. `build.ts` draws
an edge from the caller to the function they name, as it already did for a
function literal in that place. A member it cannot bind, `svc.onRow` on an
untyped `svc`, keeps a chained call open when the repository defines `onRow`.

`tests/graph/express-factories.test.ts` adds eight cases. Five failed on the code
before the change, on Linux. The other three are guards: a repo-defined method
on a repo call's result, `.call` on a returned function, and an unbindable
member handed over. `PARSER_VERSION` is 12 and `RESOLVER_VERSION` 15.

On Juice Shop, sites in reachable code fell from 246 to 105, and finding states
did not change. Still read as a call through a value: a method on an array
literal or a subscript (`[...values].sort`, `table[k].indexOf`). So is one on a
string expression (`'admin@' + config.get`) or on a dynamic `import()`.

## D-037 — A method on an array literal or an element read as a call through a value

D-036 left two shapes of the same defect. `[...values].sort()` was recorded with
its source text as the callee, and a long literal was cut off mid-element. An
element's method, `table[k].indexOf(x)`, was recorded as `table[...].indexOf`.
Neither is a dotted name, so `isDynamic` read both as calls through a value.

The parser now writes an array literal in a callee as `[…]` and an index on a
call's result as `[...]`. `isDynamic` reads `[…].sort` as Array code. It reads
an element's method as library code unless the repository defines a function by
that name. Then the table may hold a repository object, `WORKERS[kind].perform`,
and the site stays open, as the C# rule already did for `_workers[kind]`.

`tests/graph/express-factories.test.ts` adds four cases. Two failed on the code
before the change, on Linux. The other two are guards: the repo-defined method
on an element, and a function handed to an array method. `PARSER_VERSION` is 13
and `RESOLVER_VERSION` 16.

On Juice Shop, call sites the graph cannot follow fell from 567 to 255 across
the repository; 262 of the sites removed are vendored scripts in
`frontend/src/assets/private`. In reachable code they fell from 105 to 97, and
finding states did not change. Most of the rest
are calls to Express's `next` parameter, which is a call through a value.
Methods on a `new` expression (`new Date().getTime`) are still read as one, as
is a string concatenation the parser takes for a callee (`'admin@' + config.get`).

## D-038 — An object built on the spot, and a typed call after an operator

D-037 left two more shapes that blocked every absence claim. The first is a
method on an object built on the spot: `new Date().getTime()`. It was recorded
with its source text as the callee, so `isDynamic` read it as a call through a
value. The constructor's arguments were never walked either, so the call in
`new Array(size(n)).fill(0)` was lost.

The second is a parser fault. tree-sitter-typescript parses
`'admin@' + config.get<string>('d')` as one call whose function is the whole
concatenation, because the type arguments bind the operator into the callee.
The callee text was `'admin@' + config.get`, so the site read as a call through
a value. A sink written that way, `'n: ' + db.query<T>(sql)`, was never
recorded, and a call in the left operand was never read.

The parser now writes `new Date(…).getTime` and walks the constructor's
arguments. For a typed call it takes the right-most operand as the callee and
walks the operands before it. `isDynamic` reads a method on `new X(…)` as library
code when the repository declares no class `X`. `new Runner().perform(x)` binds to
the repository's `Runner` through the resolver, as a variable built from it would.

`tests/graph/express-factories.test.ts` adds five cases, and all five failed on
the code before the change, on Linux. `PARSER_VERSION` is 14 and
`RESOLVER_VERSION` 17.

On Juice Shop, call sites the graph cannot follow fell from 255 to 194 across the
repository, and from 97 to 72 in reachable code. Finding states did not change.

Calls to Express's `next` parameter are most of what remains. Methods on a
parenthesized expression (`(x ?? []).join`), a string literal (`'*'.repeat`) or a
regular expression (`/^a/.test`) are still read as calls through a value.

## D-039 — Express's `next` and the middleware it hands on to

After D-038, most of the call sites in reachable code that Juice Shop's graph
could not follow were `next()`. A call to a parameter is a call through a value,
so every Express application answered `unknown` where it could have answered
`unreachable`. Decision 0028 reads `next` as Express's router when the caller is
an Express entry and `next` is its third parameter of three, or its fourth of
four. The router runs only registered handlers, which are entries already.

That holds only if every registration is read, and five shapes were not. A
factory without a path, `app.use(audit())`, made no entry. Neither did a factory
called as a method, `app.use(security.isAuthorized())`, or an arrow-returning
factory, `export const f = () => (req, res, next) => …`. Only the first handler
of `app.get('/x', check, respond)` was kept, and `app.route('/x').get(show)` was
not read at all.

So a sink in such a middleware had no entry above it. On the code before this
change, a sink in `security.isAuthorized()`'s returned closure answered
`unreachable`, because the `next()` beside it was unreached too. The parser now
reads all five shapes, and `resolveMemberName` binds a factory or handler named
through a module.

`tests/graph/express-factories.test.ts` adds eight cases. Seven failed on the
code before the change, on Linux. The eighth is a guard: `next` in a function
Express does not call stays open. `PARSER_VERSION` is 15 and `RESOLVER_VERSION`
is 18.

On Juice Shop, entry points rose from 67 to 111 and `reachable` findings from 3
to 5. Call sites the graph cannot follow in reachable code fell from 72 to 17.

Three `next` calls stay open, and should. Two are helpers that a handler calls
with its own `next`, `quantityCheck(req, res, next, id, n)`. The third,
`retrieveUserList`, is returned by name from its factory, a shape that is still
not read.

Handlers passed in an array, spread from a variable, or registered through a
framework other than Express are not read either. A sink in one of those can
answer `unreachable` (decision 0028, Consequences).

## D-040 — A destructured parameter shifted every parameter after it

`extractParams` skipped a parameter that binds no single name, `({ body }, res,
next)`, and numbered the rest from where it was. So `res` took index 0, and the
argument mapping in `build.ts` handed the first argument to it. In
`run({ verbose }, cmd)` called as `run(req.query, 'ls')`, `cmd` received the
tainted `req.query`. The sink answered `exploitable` on a value path that does
not exist, which is the claim this product must never make.

The parameter is now kept in its position under a name no reference can spell,
`<pattern@0>`. Its fields are not yet bound to the argument, so taint through a
destructured parameter is lost rather than misplaced. The test that shows it
failed on the code before the change with `exploitable`, and now answers
`reachable`. It also made D-039's rule miss every Juice Shop handler written
`({ body }, res, next)`, since `next` was the second parameter of two.

## D-041 — A scanner's failure reason is unbounded

Found by the real-repository precision study on 24 December 2026. On two C
repositories (`yaml/libyaml` and `libexpat/libexpat`), opengrep returned a
`PartialParsing` error whose message quotes the whole unparseable file excerpt.
`describeErrors` (`src/scanners/opengrep.ts:631`) joins up to three messages with
no length cap, so the scanner's `reason` exceeded the contract schema's
`maxLength: 2048` (`schema/findings-2.schema.json:2027`). The scan failed its own
`arniko.findings/2` validation and wrote no JSON document: the scan exited 1 with
a validation error instead of emitting the findings the other scanners produced.

The failure is loud, not silent, so it is not the false-clean class. It still
loses a document that other scanners had already populated. The fix is to bound
`describeErrors` (and any other scanner reason) to the schema limit, with a test
that feeds a long error message through the adapter and validates the document.

Fixed on 24 December 2026. `clampReason` (`src/scanners/contract.ts`) bounds a
scanner reason to the schema's 2,048-character limit with a ` … [truncated]`
marker. It is applied in `baseResult` (every `skippedResult` and `failedResult`),
in `describeErrors` (the `warnings` and per-source error strings), and at the
contract boundary in `src/contract/normalise.ts` (scanner reasons and rule-source
refusal reasons). `tests/contract/long-message.test.ts` feeds a 6,000-character
`PartialParsing` error through the opengrep adapter and validates the document
against the schema.


## D-042 — An absent version or licence was filled with a guessed default

Found by the German market research of 26 December 2026. `dtrack-rs` filled
facts the source did not state. An absent SPDX or CycloneDX version became
`0.0.0`. An absent licence became `MIT OR Apache-2.0`, or `MIT` for a
`package-lock.json` entry. Every `Cargo.lock` package was labelled
`MIT OR Apache-2.0` although the lockfile states no licence. The napi addon
turned a missing `spdxLicense` into `NOASSERTION`. A `Cargo.lock` package with
no version was dropped from the component list. A `package-lock.json` or
`yarn.lock` entry with no version was skipped without a word. The TypeScript
root component fell back to `0.0.0` when the tree named no version.

A guessed version matches the wrong advisory and a guessed licence states a
permission nobody granted. The fix records `unknown` for an absent version or
licence (`UNKNOWN`, `sbom_component` in `dtrack-rs`). A versionless lockfile
entry stays as unresolved (`no_version`) or as a component with version
`unknown`. The inventory and the signed VEX attestation carry a `coverage`
record. `tests/compliance/sbom-unknown-coverage.test.ts` and the `dtrack-rs`
unit test `test_unknown_versions_and_licences_are_preserved_and_reported` fail
on the old defaults. Decision: ADR 0033.
