# Arniko v0.3.0 — pilot release notes

Built and tagged on the local forge (`arniko/arniko-v5`), not published anywhere.
Nothing in this release has been pushed to github.com.

## Tag history

`v0.3.0` was first cut at `2119778`, the merge of the release branch itself, before
five branches behind it in the queue had landed. That tag was never published: it
existed only on two local forges, neither of which outlives the machine that ran
them, and no remote anywhere has ever carried it. It was replaced rather than
followed by a `v0.3.1`, because three tags for one unreleased version is worse than
one accurate one.

This tag points at the merge of the branch that carries these notes, whose tree is
the gated merge result `9a8b714` — the commit the gate posted `success` on, with all
thirteen checks accounted for.

## What is in this tag

| Branch | Pull request | What it adds |
| --- | --- | --- |
| `benchmark-corpus` | #26 | A fixed benchmark corpus with positive, negative and safe cases per CWE class, scored against a baseline, with the false negatives published. |
| `capy/suite-harness-and-java-graph` | #30 | OWASP suite definitions and a scorer, SARIF projection, and a Java parser for the code graph. |
| `capy/crypto-rule-pack` | #38 | A first-party crypto rule pack. |
| `capy/request-level-proof` | #33 | A second proof mechanism: make the HTTP request that reaches the handler, rather than calling it. |
| `rules-provenance` | #40 | A rule-source registry with licences and terms, Arniko's own pack as the default, and per-finding rule provenance. |
| `capy/arniko-loop-objectives-measured` | #35 | `arniko loop report --base --head`: state transitions with their evidence, KPIs, tasks, and a chained journal. |
| `ci/local-gate` | #1 (forge) | `scripts/local-gate.sh` and the merge rule it enforces. |
| `ci/local-gate` + fixes | #12 (forge) | The four findings from the gate's independent review, and a defect of our own: the native-check skip scoped to node legs only, `126` treated as a failure, calibration either nonzero or a named skip with its count, and the failure reason and diagnostics printed before cleanup. Plus `pending` on start and a verdict on every exit. |
| `ci/pull-request-check` | #42 (forge) | A pull-request check that compares two commits and gates on state, for the case where the queue has moved since a branch was reviewed. |
| `capy/a-missing-edge-is` | #31 (forge) | Reachability states that carry their evidence: `unreachable` now requires the absence of a path to be established, and an unresolved call site inside reachable code answers `unknown` with `not_analysed` as the reason. |
| `capy/a-tool-that-runs` | #34 (forge) | The adapter-silence fix: a tool that runs and says nothing useful is a failed tool, not a clean scan. |
| `capy/hosting-and-cost-design` | #43 (forge) | The hosting and cost design for the threat-intelligence pool. |
| `agent/ARNI-61/agent-system` | #41 (forge) | Repository contracts, decision records, the policy block, and `docs/verification.md` — what verifies this repository, and what does not. |

## What is not in this tag, and why

One branch was queued for this release and is not in it.

- **`feat/web-ui` (#36), the web interface.** Does not build. `src/orchestrator.ts:57`,
  `src/cli.ts:19` and `src/index.ts:14-15` import `./coverage/census.js`, and
  `src/coverage/census.ts` exists in no branch: `tsc --noEmit` reports
  `error TS2307: Cannot find module './coverage/census.js'` three times and
  `../coverage/census.js` once. Writing that module decides what the census counts
  and how it agrees with what a scan analysed, so it was not invented to make a
  build green. The branch stays unmerged until someone owns that decision.

## Known limitations

- **Recall is published for every rule configuration, and Java's is low.**
  OWASP Benchmark, file level, the first-party pack a default install runs: Python
  0.1 at 59.3% TPR and 15.8% FPR, Java 1.2 at 68.3% TPR and 18.4% FPR. With the
  pinned `semgrep-rules` pack opted in, the same suites read 42.9% / 30.2% and
  93.9% / 23.5%. With `p/security-audit` opted in they read 32.3% / 23.4% and
  93.4% / 17.7%, and that pack is not pinned, so the registry resolves it at scan
  time and its row moves when the registry does. No claim of detection parity is
  made anywhere in this release. `docs/benchmarks.md` names the corpus, the
  configuration and the command behind every figure.
- **The corpus figure is our own labels, not an external score.**
  `arniko benchmark` catches 97.6% of the vulnerable cases in this repository's
  52-case corpus at 44.0% precision, and its one miss is published. No case was
  excluded from the run: all eight scanners were present, so every tree ran the
  scanners it needed. The labels are ours, so the figure measures how well Arniko
  finds what Arniko decided a vulnerability looks like. It is not comparable with an
  external suite.
- **The merge gate is a step somebody runs, not a service.** There is no Actions
  runner on the build machine, so `scripts/local-gate.sh` must be run and must post
  its verdict to the forge. Branch protection blocks a merge until a `success`
  exists in the `local-gate` context, which is the safe direction: a gate nobody ran
  blocks rather than passes. The script posts `pending` when it starts and a verdict
  when every path out of it is taken, including an interrupted run, which resolves
  to failure rather than leaving a `pending` that reads as in-progress forever.
- **GitHub Actions does not run for this repository, and `docs/verification.md` says
  so.** Every job fails at zero steps with "the job was not started because recent
  account payments have failed or your spending limit needs to be increased". A pull
  request "waiting on CI" here is waiting on nothing, so an absent red X is not a
  green one. The gate is the thing that ran.
- **Two checks in `.github/workflows/ci.yml` did not run for these merges:** the
  testbed image and `tests/e2e` (a 5-15 GB image and the real scanner binaries), and
  the node 20 and 22 legs. Both are opt-in in the gate (`--testbed`, `--matrix`) and
  every merge recorded here skipped them with that reason in its table.
- **The gate script has had one independent review, of a snapshot.** That review read
  `origin/ci/local-gate` at `18d3075`, a frozen mirror of an earlier state, so its
  findings were fixed against a tree the forge had already moved past. The version in
  this tag carries those four fixes and has been re-run on the tagged tree. A review
  of the current script, by an agent that did not write it, was commissioned when this
  tag was cut; its findings land as a follow-up, not as a different `v0.3.0`.
- **The web UI is absent**, so anything the release plan describes as "the web UI at
  `/ui`" is not in this tag.
