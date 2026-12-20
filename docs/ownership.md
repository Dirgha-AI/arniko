# Ownership and the conflict protocol

This file exists to prevent one failure: two agents editing one derivation and
neither noticing. One rebuilds the graph index against a resolver the other is
changing. One bumps a state mapping while the other adds a consumer of the old one.
Both branches pass their own tests.

Ownership is by module. The map is here, and the protocol below is what a second
thread follows when it finds the file already taken.

## The map

Eight departments, each owning a layer's defects end to end — design, build,
test, adversarial review, report. A module has exactly one owning department,
and that department answers for its invariants wherever they are used.

| # | Department | Owns | Its failure mode |
|---|---|---|---|
| 1 | Scanners and adapters | The adapters, the shared execution wrapper, the signals registry, the licence gate, the false-clean contract | A tool that breaks quietly and reads as a clean result |
| 2 | Code graph and analysis | Parsers, name resolution, entry points, reachability, language breadth | An absence claim built on a missing edge |
| 3 | Verification and proof | The sandbox, the execution templates, the request drivers, the arrival-evidence rule | A proof that did not execute reading as one that did |
| 4 | Contract and reporting | `arniko.findings/2`, the presenter, SARIF, CSAF, VEX, the compliance mappings | Output a customer cannot hand to an auditor |
| 5 | Platform and API | The HTTP API, auth, tenancy, storage, the MCP surface | A second model of what a scan said |
| 6 | Corpus and benchmark | The labelled corpora, the OWASP suites, the scoring, the cost model, the published numbers | A number nobody can reproduce |
| 7 | Release and distribution | Packaging, images, air-gap bundles, the local gate, the forge, versioning, the changelog | A release nobody can install offline |
| 8 | Enterprise readiness | SSO and SCIM, RBAC, HA, audit, threat model, hardening, deployment documentation | Failing a procurement review we could have studied for |

| Module | Owner |
|---|---|
| `src/scanners/` | 1 — Scanners and adapters |
| `src/secrets/` | 1 — Scanners and adapters |
| `src/detectors/` | 1 — Scanners and adapters |
| `src/orchestrator.ts` | 1 — Scanners and adapters |
| `src/rules/` | 1 — Scanners and adapters |
| `src/graph/` | 2 — Code graph and analysis |
| `src/iac/` | 4 — Contract and reporting |
| `src/extensions/` | 1 — Scanners and adapters |
| `src/judge/` | 2 — Code graph and analysis |
| `src/verify/` | 3 — Verification and proof |
| `src/suite/` | 5 — Platform and API |
| `src/scope/` | 3 — Verification and proof |
| `src/oracle/` | 3 — Verification and proof |
| `src/session/` | 3 — Verification and proof |
| `src/engage/` | 3 — Verification and proof |
| `src/dast/` | 1 — Scanners and adapters |
| `rules/dast/` | 1 — Scanners and adapters |
| `src/recon/` | 3 — Verification and proof |
| `src/review/` | 3 — Verification and proof |
| `src/install/` | 7 — Release and distribution |
| `src/version/` | 7 — Release and distribution |
| `src/contract/` | 4 — Contract and reporting |
| `src/capabilities/` | 4 — Contract and reporting |
| `src/triage/` | 4 — Contract and reporting |
| `src/policy/` | 1 — Scanners and adapters |
| `src/supplychain/` | 7 — Release and distribution |
| `src/pool/` | 4 — Contract and reporting |
| `src/exporters/` | 4 — Contract and reporting |
| `src/compliance/` | 4 — Contract and reporting |
| `src/vex/` | 4 — Contract and reporting |
| `src/types/` | 4 — Contract and reporting |
| `schema/`, `drizzle/` | 4 — Contract and reporting, because the schema is the contract; 5 reviews any change that reaches storage |
| `src/api/` | 5 — Platform and API |
| `src/coverage/` | 5 — Platform and API |
| `src/auth/` | 5 — Platform and API (8 owns SSO, SCIM, RBAC extensions) |
| `src/db/` | 5 — Platform and API |
| `src/observability/` | 5 — Platform and API |
| `src/mcp/` | 5 — Platform and API |
| `src/operator/` | 5 — Platform and API |
| `src/integrations/` | 5 — Platform and API |
| `src/services/` | 5 — Platform and API, pending a decision on billing |
| `src/app.ts`, `src/server.ts` | 5 — Platform and API |
| `src/cli/` | 7 — Release and distribution |
| `src/dependencies/` | 1 — Scanners and adapters |
| `src/autofix/` | 1 — Scanners and adapters |
| `src/scoring/` | 6 — Corpus and benchmark |
| `src/feeds/` | 6 — Corpus and benchmark |
| `src/context/` | 6 — Corpus and benchmark |
| `src/cost/` | 6 — Corpus and benchmark |
| `src/benchmark/` | 6 — Corpus and benchmark |
| `src/knowledge/` | 6 — Corpus and benchmark |
| `src/loop/` | 4 — Contract and reporting |
| `src/aggregate/` | 4 — Contract and reporting |
| `src/lsp/`, `editors/` | 4 — Contract and reporting |
| `tests/e2e/fixtures/`, benchmark corpora | 6 — Corpus and benchmark |
| `src/cli.ts`, `src/cliOutcome.ts` | 7 — Release and distribution |
| `src/bundle/` | 7 — Release and distribution |
| `src/ci/`, `src/performance/` | 7 — Release and distribution |
| `scripts/`, `Dockerfile*`, `.github/`, packaging | 7 — Release and distribution |
| `src/audit/` | 8 — Enterprise readiness |
| `src/security/` | 8 — Enterprise readiness |
| `src/safety/` | 8 — Enterprise readiness |
| `src/middleware/` | 8 — Enterprise readiness |
| `src/monitors/` | 8 — Enterprise readiness |
| `docs/`, `AGENTS.md`, `GLOSSARY.md` | The department whose subject the document describes |

A module's own `AGENTS.md` repeats its owner, so an agent reading only that file
still knows who to ask.

## The derivation register

A derivation is a value computed once and reused, where a stale copy is a wrong
answer that looks current. Each one has an owner and a version. Change how one is
derived and you bump its version in the same commit, or an index built before the
change keeps answering with the old answer.

| Derivation | Stored at | Version constant | Owner |
|---|---|---|---|
| Code graph index | `<target>/.arniko/graph.db`, MCP cache | `RESOLVER_VERSION` (`src/graph/indexer.ts`), `GRAPH_PROVIDER_VERSION` (`src/graph/provider.ts`) | 2 |
| Contract document | everywhere output is read | `CONTRACT_VERSION`, `CONTRACT_SCHEMA_URI` (`src/contract/types.ts`) | 4 |
| `src/db/schema.sql` | in-tree, generated | `drizzle/` migrations; `scripts/sync-schema-sql.mjs --check` | 5 |
| Captured scanner output | `tests/fixtures/output/` | `versions.json`, written by `scripts/capture-scanner-fixtures.mjs` | 1 |
| Risk scores stored on a scan | `scan.risk`, `finding.risk` | the formula in `src/scoring/risk.ts`; a change needs an ADR | 6 |
| Exposure factors | `scan` deployment snapshot | `src/context` scale, `docs/risk-model.md` | 6 |
| Cost rates | `TOOL_RATES` | the measurement comment above the table | 6 |
| Benchmark numbers | `plans/BENCHMARK-PLAN.md`, corpus runs | the corpus commit and the scoring formula | 6 |

A change that touches a derivation's inputs but not its version is a defect, not
a review nit. These are the tests that make the claim true — for each constant,
the test that would fail if a stale artefact were silently reused:

| Derivation | Constant | Test that proves a stale artefact is not trusted |
|---|---|---|
| Graph index | `RESOLVER_VERSION` | `tests/graph/reachability.test.ts` — "replaces an index written by a different resolver": an older stored signature is replaced and the derived graph is complete afterwards. The re-derive branch itself is exercised by the binding tests in the same file, which change the signature the same way. |
| Contract document | `CONTRACT_VERSION`, `CONTRACT_SCHEMA_URI` | `tests/contract/schema-types.test.ts` — the document's `contract` field must equal the constant and validate against the committed schema, so a document from another major fails rather than parses. |
| `src/db/schema.sql` | the `drizzle/` migrations | `tests/db-migrations.test.ts` — applies the migrations to an empty database and fails when the generated file and the log disagree. |
| Captured scanner output | `versions.json` | `tests/scanners/captured-run.test.ts` replays the pinned captures. **The merge that keeps another tool's version (`scripts/capture-scanner-fixtures.mjs:271`) has no test**, so a re-capture that dropped a line would pass. |
| Stored risk snapshot | the formula in `src/scoring/risk.ts` | None, and by design: a stored snapshot is not re-derived on read, because a score has to stay reproducible with the inputs it was computed from (ADR-0005). A formula change is therefore a decision record, not a rebuild — and old scans keep answering as they did. |

Two of those rows are honest gaps. They are rows rather than omissions because a
register that lists only the derivations it can prove is a smaller claim than it
looks.

## Branches

- **Name:** `agent/ARNI-NN/<slug>` for a thread; `feat/<slug>`, `fix/<slug>`,
  `chore/<slug>` for a person. The thread code is what links a branch to its
  report and its decision records.
- **One branch, one module.** Two modules' invariants change only with a
  `Cross-module:` line in the pull request body naming both owners.
- **Fork from `main`**, never from another unmerged branch unless the change
  depends on it (then stack, below).
- **Rebase before review opens.** Once a review is open, `git merge origin/main`
  and push; a force-push invalidates the reviewer's line references.
- **Never push to a branch you did not create**, and never force-push a branch
  with an open review.
- **Stack only on an unmerged dependency.** `pr_create` with `base` naming the
  parent branch, one layer per concern, and never two layers that touch the same
  file. When the parent merges, rebase the child onto `main` and retarget it.

## When two threads touch one file

1. **Look first.** Before editing, check the open pull requests for the module
   (`pr.search` by module path, or the local forge's list) and read the module's
   `AGENTS.md`. If a branch is already open on the same invariant, comment there
   or take a different concern.
2. **Claim it in the body, not in a chat.** Every pull request carries:

   ```
   Issue: ARNI-61 / SAL-110
   Ownership: <department> / <module>
   Files: src/graph/trace.ts, src/graph/provider.ts
   Derivation: graph-index (RESOLVER_VERSION)
   Cross-module: src/contract/ (none)
   ```

   A reviewer reads that before the diff.

   **When this applies: from ADR-0011 forward, not retroactively.** Every pull
   request opened after this rule landed carries the header, including the one
   that introduced it. Pull requests already open when it landed are not edited to
   add one.

   A header written after the work is a claim about a decision that was not made
   at the time. The header is only worth reading if its absence means something.

3. **First merge wins the file.** The second branch rebases onto the new `main`
   and re-runs the gate. Nobody reverts the first merge to make room.
4. **A mechanical conflict is the author's.** Adjacent lines, an import block, a
   formatting difference: resolve in the rebase, keep both changes, re-run the
   module's tests.
5. **A semantic conflict stops both threads.** A semantic conflict is when both
   changes alter the *same* behaviour or derivation. That covers the same state
   mapping, the same threshold, the same version constant, the same invariant
   sentence in a module contract. Resolve it like this:
   - the two authors compare the diffs against the decision records that govern
     the module;
   - **the module owner decides.** If the module owner wrote one of the two, the
     other author states the objection in the pull request and the owner answers
     it there;
   - if both authors *are* the owner (one department, two threads), the
     department's Captain decides, and the decision is recorded as an ADR or an
     amendment to one. It is not recorded as a merge-comment thread;
   - the losing change is withdrawn in a commit that says which decision it lost
     to, so the record is not a force-push.
6. **If a wrong merge lands, fix forward.** A revert is a patch release when a
   published claim became false; a backlog item is not an option (`plans/RELEASE-CADENCE.md`).

## Escalation

| Question | Decided by |
|---|---|
| Is this code correct and honest? | The owning department, with an independent reviewer from another one |
| Which of two valid designs ships? | The owning department's Captain |
| Does the claim we publish change? | Arniko (delivery) with Lantern (what buyers read) |
| Scope, release timing, anything off-limits | Salik |

An owner who is unavailable does not mean the merge proceeds. It means the pull
request waits, and the report says so.
