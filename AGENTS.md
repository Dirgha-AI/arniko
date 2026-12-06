# Working in Arniko

This is the entry point. Every agent, and every person, starts here. It says what the product guarantees, what a unit of work is, how to check your own work, and where the durable memory lives.

Arniko is a security scanner for regulated enterprises. Its claim is narrow and
it is the whole product: **it does not fabricate.** A finding carries a state —
`exploitable`, `reachable`, `present`, `unreachable`, `not_applicable` or
`unknown` — and the evidence that state requires. A scanner that did not run is
`skipped` with a named cause. No result is described as free of findings.

## Build, test and platform

```bash
pnpm install --frozen-lockfile
pnpm build            # TypeScript, then the native VEX addon when Rust is present
pnpm typecheck        # tsc --noEmit
pnpm test             # vitest
pnpm gate             # lint, docs style, typecheck, test typecheck, build, full suite
pnpm gate:rust        # cargo test --workspace, when a crate changed
```

Linux is supported: CI runs on `ubuntu-24.04`, and release artifacts are built and verified there. macOS is best-effort and not covered by CI. Windows needs WSL2 or a Linux container, because several fixtures and scanner binaries are POSIX; a Windows failure is environmental until Linux reproduces it. The full status is in `docs/LIMITS.md`.

## Read in this order

1. **`GLOSSARY.md`** — the six states, evidence, skip reason, false clean, narrowing and reachability. A change that misuses a word here is wrong.
2. **`docs/decisions/README.md`** — the decisions already made and the modules
   each one governs.
3. **`docs/testing.md`** — the test policy, coverage floors and module audit.
4. **`docs/defects.md`** — what is broken and what is accepted rather than fixed.
5. **`docs/ownership.md`** — the owner map, derivation register and conflict protocol.
6. **`src/<module>/AGENTS.md`** — the contract for the module you are touching.
7. **`docs/LIMITS.md`** and **`llms.txt`** — platform support and what is not built.
8. **`src/graph/README.md`** — only when you touch the graph.

If two disagree, the more specific one wins: a module contract beats this file,
an accepted decision record beats both, and code beats drifted documentation —
then fix the documentation in the same commit.

## The claim you cannot break

- **No unsupported state.** `reachable` needs a path. `unreachable` needs a
  completed analysis, never an unresolved edge. `exploitable` needs an executed check. `not_applicable` needs the excluding rule. `unknown` needs a reason.
- **Failed is not clean.** Empty output, unparseable output, a missing report and a tool that never ran are different things; none is "no findings". `src/scanners/execution.ts` owns that decision.
- **`unknown` never folds into `unreachable`**, and no user-facing output calls a
  subset free of findings. The honest sentence names the analysed subset.
- **A number has provenance.** `measured`, `configured` or `assumed`. Uncertainty
  is 0.5, not 0.
- **A claim in a pull request body has a command above it.**

## The unit of work

One work item, one branch, one module, one pull request.

| Step | Artifact | Where it lives |
|---|---|---|
| 1. Work item | Thread code `ARNI-NN`, owner, one-line goal, issue key (`SAL-110`) | Capy thread; report at `reports/ARNI-NN.md`; issue key in the PR body |
| 2. Decision | A record written **before** the code | `docs/decisions/NNNN-<slug>.md` |
| 3. Branch | `agent/ARNI-NN/<slug>`, forked from `main` | `git` |
| 4. Gate | The command and its tail, pasted into the PR body | `pnpm gate` output |
| 5. Review | Findings with a disposition each — fixed or rebutted | The PR review thread |
| 6. Merge | A merge commit on `main`, entry under `[Unreleased]` | `main`, `CHANGELOG.md` |
| 7. Defect | A row with file and line | `docs/defects.md` |

A change is not done until its module documentation, its changelog entry and its tests are in the same commit as the code. Also in that commit: the `AGENTS.md` update when an invariant changed, `CHANGELOG.md` under `[Unreleased]`, the test that fails before the fix, a decision record when a question is settled, and a glossary entry when a term lands.

`tests/docs/agent-system.test.ts` fails a module without a contract, an unindexed
decision record, or a contract whose test command names no test.

## The three gates

Run them in this order. Passing gate one is passing gate one and nothing else.

1. **Tests that would have caught it.** Every new behaviour has a test, and that
   test fails against the code before the change. A test that passes on the pre-fix code is not evidence.
2. **An adversarial audit, by you, of your own work.** Assume it is wrong. Hunt
   the classes already shipped here: a failed analysis read as a quiet one, a
   state the evidence does not support, a derivation whose version was not
   bumped, a claim with no command behind it, a test that reaches no named
   branch.
3. **Independent review by an agent that did not write the code.** Read the diff,
   then the description, then check every claim against a command. Every finding
   is fixed or explicitly rebutted in the pull request.

```bash
pnpm gate        # lint, docs style, typecheck, typecheck of tests, build, full vitest suite
pnpm gate:rust   # cargo test --workspace, when a crate changed
```

CI on GitHub is billing-blocked. The local gate and forge are the record. When a
gate could not run, say so in the pull request rather than implying it passed.

## Coordination

- **One branch, one module.** Two modules' invariants changed is two pull requests unless it is one edit with one reason; then the body carries a `Cross-module:` line naming both owners.
- **Ownership is by module, not by file.** The map is `docs/ownership.md`.
- **A derivation has one owner and a version.** The register in
  `docs/ownership.md` lists every cached value and its version constant; changing
  the derivation bumps the constant.
- **Rebase before review; merge after.** Rebase onto `main` while the branch is
  private. Once review is open, `git merge origin/main` instead. No force-push.
- **Stack only on an unmerged dependency**, with `base` naming the parent, and
  never stack two pull requests that touch the same file.
- **A semantic conflict is decided by the module owner**, not the merge holder.

## Memory

The shared memory is in this repository, in one copy, read by agents and people.

| What | Where | Kept true by |
|---|---|---|
| Decisions and reasons | `docs/decisions/` | Append-only; supersede, never edit. Index in `docs/decisions/README.md` |
| Defects | `docs/defects.md` | A row with file, line, status and owner |
| Vocabulary | `GLOSSARY.md` | Defined when a term lands; misuse is a review finding |
| Module contracts | `src/<module>/AGENTS.md` | Updated in the same commit as the code |

Find the decision that governs your change by its `Governs:` line. If none does
and a reasonable engineer could choose differently, write one. Release status,
thread state and who is working on what belong in the captain drive.

## Repository map

| Path | What it is | Contract |
|---|---|---|
| `src/cli.ts`, `src/orchestrator.ts` and root files | Command surface, scan fan-out, process lifecycle | `src/AGENTS.md` |
| `src/scanners/` | Adapters, execution wrapper, false-clean contract | `src/scanners/AGENTS.md` |
| `src/graph/` | Parsers, call and value graph, reachability | `src/graph/AGENTS.md` |
| `src/verify/` | Execution harness; the only road to `exploitable` | `src/verify/AGENTS.md` |
| `src/contract/` | `arniko.findings/2`, schema, projectors | `src/contract/AGENTS.md` |
| `src/judge/`, `src/scoring/`, `src/context/` | Jury, binder, risk factors, SLA, exposure | per module |
| `src/api/`, `src/auth/`, `src/db/`, `src/audit/` | HTTP, identity, tenancy, storage, audit | per module |
| `src/observability/`, `src/mcp/`, `src/integrations/` | Logs, metrics, agent surface, outbound systems | per module |
| `src/compliance/`, `src/exporters/`, `src/vex/` | SBOM, control mappings, SARIF, VEX | per module |
| `src/detectors/`, `src/cost/`, `src/types/` | Post-scan policy, cost preview, vocabulary | per module |
| `src/security/`, `src/middleware/`, `src/monitors/`, `src/services/`, `src/ci/`, `src/performance/` | Partly wired controls and unreached scaffolding — read the contract first | per module |
| `schema/`, `drizzle/`, `tests/`, `scripts/`, `crates/` | Schema, suite, build scripts, Rust VEX engine | `src/db/AGENTS.md`, `docs/testing.md`, `src/vex/AGENTS.md` |

## Hard limits

- **Never push to `Dirgha-AI/arniko`.** It is public and behind this one. Work
  happens in `salikshah/arniko-v5`.
- **No publish, no release, no repository creation** without an explicit,
  per-instance instruction from Salik.
- **Never merge your own pull request without the three gates on the record.**
- **Do not restructure the repository** before the v0.3.0 pilot lands. That is a
  separate change with its own decision record (ADR-0010).
- **Never fabricate** a result, number, test or citation. If you could not check
  something, write that it could not be checked and why.
