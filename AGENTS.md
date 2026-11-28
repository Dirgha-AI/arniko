# Working in Arniko

This is the entry point. Every agent, and every person, starts here. It says what
the product guarantees, what a unit of work is, how to check your own work, how
two threads share a file, and where the durable memory lives.

Arniko is a security scanner for regulated enterprises. Its claim is narrow and
it is the whole product: **it does not fabricate.** A finding carries a state —
`exploitable`, `reachable`, `present`, `unreachable`, `not_applicable`,
`unknown` — and the evidence that state requires. A scanner that did not run is
`skipped` with a named cause. Nothing is ever called "clean".

## Read in this order

1. **`GLOSSARY.md`** — the words. Six states, evidence, skip reason, false
   clean, narrowing, reachability. A change that misuses one of these words is
   wrong even if it compiles.
2. **`docs/decisions/README.md`** — the index of decisions already made and the
   modules each one governs. Read the decisions that govern your module before
   you design anything.
3. **`docs/testing.md`** — the test policy, the coverage floors, and the module
   audit. It says what "tested" means here.
4. **`docs/defects.md`** — what is already known to be broken, and what is
   accepted rather than fixed. Read it before you trust a module's numbers.
5. **`docs/ownership.md`** — module to owning department, the derivation register
   and the conflict protocol.
6. **`src/<module>/AGENTS.md`** — the contract for the module you are touching:
   purpose, invariants, test command, owner, and what it must never do.
7. **`src/graph/README.md`** — only when you touch the graph. It is the long
   design document for the one module that has one.

If two of these disagree, the more specific one wins: a module contract beats
this file, an accepted decision record beats both, and code beats documentation
that has drifted — then fix the documentation in the same commit.

## The claim you cannot break

- **No unsupported state.** `reachable` needs a path. `unreachable` needs a
  completed analysis that resolved the route, never an unresolved edge.
  `exploitable` needs an executed check. `not_applicable` needs the excluding
  rule. `unknown` needs a reason.
- **Failed is not clean.** Empty output, unparseable output, a missing report
  and a tool that never ran are four different things, and none of them is "no
  findings". `src/scanners/execution.ts` owns that decision for every adapter.
- **`unknown` never folds into `unreachable`**, and the word "clean" appears in
  no user-facing output. The only honest sentence is "no findings in the
  analysed subset", with the subset named.
- **A number has provenance.** A risk factor says `measured`, `configured` or
  `assumed`. Uncertainty is 0.5, not 0.
- **A claim in a pull request body has a command above it.**

## The unit of work

One work item, one branch, one module, one pull request. The artifact at each
step is named because the next agent has to find it.

| Step | Artifact | Where it lives |
|---|---|---|
| 1. Work item | A thread code (`ARNI-NN`) with an owner and a one-line goal, plus the issue key when the work came from one (`SAL-110`, `PIC-41`) | The Capy thread; its report lands in the captain drive at `reports/ARNI-NN.md`; the issue key goes in the pull request body |
| 2. Decision, if one is needed | A record written **before** the code | `docs/decisions/NNNN-<slug>.md` |
| 3. Branch | `agent/ARNI-NN/<slug>`, forked from `main` | `git` |
| 4. Gate | The command and its tail, pasted into the pull request body | `pnpm gate` output in the PR description |
| 5. Review | Findings with a disposition each — fixed, or rebutted with a reason | The PR review thread, per `docs/ownership.md` |
| 6. Merge | A merge commit on `main` and an entry under `[Unreleased]` | `main`, `CHANGELOG.md` |
| 7. Defect, if one is found | A row in the register with file and line | `docs/defects.md` |

A change is not done until **its module documentation, its changelog entry and
its tests are in the same commit as the code.** That rule is the difference
between a repository that describes itself and one that describes what it used
to be. Concretely, in the same commit:

- the module's `AGENTS.md` updated when an invariant, a test command or a
  failure mode changed;
- `CHANGELOG.md` under `### Added`, `### Changed` or `### Fixed` in
  `[Unreleased]`, in the voice the existing entries use: what changed, why it
  matters, and the file that carries it;
- the test that fails before the fix;
- a new `docs/decisions/` record when the change settles a question that a
  future agent would otherwise re-open;
- a `GLOSSARY.md` entry when a new term enters the product's vocabulary.

`tests/docs/agent-system.test.ts` enforces the structure of this system: a
module directory without a contract, an unindexed decision record, or a contract
whose test command names no existing test fails the suite.

## The three gates

Run them in this order. A branch that passes gate one has passed gate one and
nothing else.

1. **Tests that would have caught it.** Every new behaviour has a test, and that
   test fails against the code before the change. A test that passes on the
   pre-fix code is not evidence; rewrite it until it fails, then fix the code.
2. **An adversarial audit, by you, of your own work.** Assume it is wrong. The
   classes to hunt are the ones that have already shipped here, each listed in
   `docs/decisions/0002` through `0005` and in `docs/defects.md`: a failed
   analysis read as a clean one, a state the evidence does not support, a
   derivation whose version was not bumped, a claim with no command behind it, a
   test that never reaches the branch it names.
3. **Independent review by an agent that did not write the code.** The procedure
   is the captain's `skills/adversarial-review/SKILL.md`: read the diff first,
   then the description, then check every claim against a command. Every finding
   is either fixed or explicitly rebutted in the pull request. Nothing is
   silently dropped.

The gate command, run on the exact tree you are shipping:

```bash
pnpm gate        # lint, typecheck, typecheck of tests, build, full vitest suite
pnpm gate:rust   # cargo test --workspace, when a crate changed
```

CI on GitHub is billing-blocked. The local gate and the local forge are the
record; a green GitHub check proves nothing here. When a gate could not run — no
test binary, no reviewer available — say so in the pull request rather than
implying it passed.

## Coordination

- **One branch, one module.** A branch that changes two modules' invariants is
  two pull requests unless the change is one edit with one reason; then the body
  carries a `Cross-module:` line naming both owners.
- **Ownership is by module, not by file.** The map is `docs/ownership.md`.
- **A derivation has one owner and a version.** The register in
  `docs/ownership.md` lists every cached or derived value and the constant that
  versions it. Change how one is derived and you bump the constant, or an index
  built before your change keeps answering with the old answer.
- **Rebase before review; merge after.** Rebase onto `main` while the branch is
  private. Once a review is open, `git merge origin/main` instead, so the review
  stays valid and no force-push is needed.
- **Stack only on an unmerged dependency**, with `base` naming the parent
  branch, and never stack two pull requests that touch the same file.
- **A semantic conflict is decided by the module owner**, not by whoever holds
  the merge button. The protocol and the escalation path are in
  `docs/ownership.md`.

## Memory

The shared memory is in this repository, in one copy, read by agents and people
alike. It is four things:

| What | Where | Kept true by |
|---|---|---|
| Decisions and their reasons | `docs/decisions/` | Append-only records; supersede, never edit. Index in `docs/decisions/README.md` |
| The defect register | `docs/defects.md` | Every defect gets a row with file and line, a status and an owner |
| The vocabulary | `GLOSSARY.md` | A new term is defined when it lands; a misuse is a review finding |
| Module contracts | `src/<module>/AGENTS.md` | Updated in the same commit as the code |

Find the decision that governs your change by reading the `Governs:` line in
`docs/decisions/README.md`, which names modules rather than topics. If no record
governs it and a reasonable engineer could choose differently, write one.

What does not belong here: release status, thread state, who is working on what.
Those go in the captain drive. A repository document that describes the current
week is wrong next week.

## Repository map

| Path | What it is | Contract |
|---|---|---|
| `src/cli.ts`, `src/orchestrator.ts` and the other root files | Command surface, scan fan-out, process lifecycle | `src/AGENTS.md` |
| `src/scanners/` | The adapters, the execution wrapper, the false-clean contract | `src/scanners/AGENTS.md` |
| `src/graph/` | Parsers, call and value graph, reachability | `src/graph/AGENTS.md` |
| `src/verify/` | Execution harness; the only road to `exploitable` | `src/verify/AGENTS.md` |
| `src/contract/` | `arniko.findings/2`, the schema, the projectors | `src/contract/AGENTS.md` |
| `src/judge/` | J0, the jury, the binder, the resolution rules | `src/judge/AGENTS.md` |
| `src/scoring/`, `src/context/` | Risk factors, SLA classes, exposure from manifests | `src/scoring/AGENTS.md`, `src/context/AGENTS.md` |
| `src/api/`, `src/auth/`, `src/db/`, `src/audit/` | HTTP surface, identity, tenancy, storage, audit trail | per module |
| `src/observability/`, `src/mcp/`, `src/integrations/` | Logs, metrics, agent surface, outbound systems | per module |
| `src/compliance/`, `src/exporters/`, `src/vex/` | SBOM, control mappings, SARIF, VEX attestations | per module |
| `src/detectors/`, `src/cost/`, `src/types/` | Post-scan policy, cost preview, the scan vocabulary | per module |
| `src/security/`, `src/middleware/`, `src/monitors/`, `src/services/`, `src/ci/`, `src/performance/` | Partly wired controls and partly unreached scaffolding — read the module contract before building on any of it | per module |
| `schema/`, `drizzle/`, `src/db/schema.sql` | The published schema and the migrations that generate it | `src/db/AGENTS.md` |
| `tests/` | The suite, mirroring `src/` by directory | `docs/testing.md` |
| `scripts/` | Build, fixture capture, schema sync, testbed | `src/AGENTS.md` |
| `crates/` | Rust: the CSAF 2.0 VEX engine and the napi addon | `src/vex/AGENTS.md` |

## Hard limits

- **Never push to `Dirgha-AI/arniko`.** It is the public repository and it is
  behind this one. Work happens in `salikshah/arniko-v5`.
- **No publish, no release, no repository creation** without an explicit,
  per-instance instruction from Salik.
- **Never merge your own pull request without the three gates on the record.**
- **Do not restructure the repository** — move directories, rename modules,
  re-layer `src/` — before the v0.3.0 pilot release lands. That is a separate
  change with its own decision record (ADR-0010). Rules and memory first.
- **Never fabricate** a result, a number, a test, or a citation. If you could not
  check something, write that it could not be checked and why.
