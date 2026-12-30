# Arniko CI

## Native baseline triggers

A baseline Git **revision** selects a tree to compare. It is not an
accepted-findings file and carries no allowed findings or exclusions.

| Selection | Environment | Behavior |
|---|---|---|
| `--baseline-ref <ref>` | `ARNIKO_BASELINE_REF` | Resolve that PR base ref, then use its verified merge base with the head. |
| `--baseline-commit <ref>` | `ARNIKO_BASELINE_COMMIT` | Use the exact resolved commit. `auto` selects fork-point resolution. |
| `--no-baseline-commit` | — | Explicitly request head-only discovery; no base ref or history is needed. |

Command-line values precede environment values. With the PR event and base-branch
variables set (`GITHUB_EVENT_NAME=pull_request` or `pull_request_target`, and
`GITHUB_BASE_REF=<base>`), the default is automatic fork-point selection. `--head`
supplies the current revision; without it, the command uses the checkout's HEAD.
Use full-history checkout/fetch so the named base ref and its ancestry are present.

Automatic mode does **not** treat the current base tip as the baseline. It resolves
the source ref, base tip and head, requires exactly one best merge base, and checks
that commit's ancestry against both actual tips. The CI result's `ciInvocation` record carries the source
selector, source ref and all resolved IDs, separate from `--baseline` exclusion data. Unrelated histories, multiple merge
bases and missing refs are *not* silently repaired. `--baseline-ref auto` is valid
only when the PR event names its base branch.

An unresolved baseline comparison exits **2 (inconclusive)** by default. The
existing explicit error-suppression switch permits a head-only fallback and names
the lost comparison; it does not declare that nothing was introduced. A head-only
discovery run (including the explicit opt-out) has no introduced-finding gate and
no new-code coverage claim. The request/result carries its discovery state and
selection metadata for the report integration to show explicitly; it is never a
substitute for an accepted-findings document.

```sh
# On a PR: compare the verified fork point, not the current base tip.
arniko ci --baseline-ref main --head HEAD

# An exact Git commit, intentionally independent of current PR ancestry.
arniko ci --baseline-commit 4d2f82e... --head HEAD

# The PR event selects the fork point without repeating the base flag.
GITHUB_EVENT_NAME=pull_request GITHUB_BASE_REF=main arniko ci
```

The existing explicit form remains a different operation:

```sh
arniko ci --base origin/main --head HEAD
# Both trees are read in full. The base is the named ref, not its merge base.
```

The full-tree comparison keeps the existing scope and rule behavior, including
whole-head scope. It still does not assert complete coverage of those trees.
Validation uses actual Git histories, including a base that advances after the
branch fork, plus unrelated and unverifiable histories (`tests/ci/baseline.test.ts`
and `tests/cli/ci-baseline.test.ts`). Decision 0048 owns this distinction.

A differential check. `arniko ci` scans two trees, compares the findings, and writes
a comment that leads with what the change introduced. It exits with an outcome a
pipeline can gate on.

The first line of the comment carries the evidence it rests on, beside the headline
(ADR-0018). It names both trees by the id the comparison used, and the time the head
analysis finished. A ref is not an identity — `HEAD` and `origin/main` move — and a
comment is read days after it was posted.

```
**Arniko: 2 findings introduced.** Base `4a42de2725e9`, head `dc968cb61502`, head analysed 2026-11-24T16:25:49Z.
```

A directory side is named by its content digest, `tree:…`, never as a commit.

```sh
arniko ci --base origin/main --head HEAD \
  --fail-on exploitable:critical,reachable:critical \
  --sarif arniko.sarif --summary arniko-ci.json --output comment.md
```

Both sides are read in full. The diff decides what the comment shows, never what
is scanned. A scan that read only the changed files cannot tell a file that is
fine from a file nobody opened. This command's output has to say which one it
means.

## Two trees

A side is a commit or a directory. A commit is unpacked with `git archive`, so an
uncommitted fix cannot change the verdict of a check about committed code. A
directory is read where it is, which lets a release tarball be compared with the
source it was built from, or one vendor drop with the next.

```sh
arniko ci --base ./dist/v0.3.0 --head ./dist/v0.4.1      # two trees, no git needed
arniko ci --base origin/main --head ./build              # a commit against a tree
```

Each side is indexed by the git blob id of every file it holds. A commit's index
comes from `git ls-tree`; a directory's comes from hashing its files with git's
own formula. The two kinds compare to each other, so a commit and a directory that
hold the same bytes produce no change at all.

A name is tried as a ref first and as a directory second. A branch called `main`
and a directory called `main` in the working tree is the only ambiguous case, and
the ref wins.

A directory side is hashed in full, so a very large tree costs time before any
scanner starts. The comparison is worth that cost: a changed file is decided by its
bytes, not by its timestamp or its line count.

A directory side has no commit, so the comment and the summary name it by its path
and by a digest of its content, `tree:<sha256>`. The summary never presents that
digest as a commit.

A directory that cannot be read is a usage error and exits `3`. A comparison that
skipped it would report its files as unchanged.

A directory side is indexed before it is scanned. The digest in the summary
describes the tree at that moment, so run a comparison of directories against a
tree nothing is writing to.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No finding in scope matched the fail policy, or the policy was `none` and nothing was asked to judge. |
| `1` | The fail policy matched a finding. |
| `2` | It ran, and the answer is inconclusive. A comment is written; the gate declines to judge. Not returned under `--fail-on none`. |
| `3` | The command could not run: bad arguments, not a git repository, a ref that does not resolve, a scan that threw. No comment is written. |

`--suppress-errors` (or `SEMGREP_SUPPRESS_ERRORS=true`) makes an inconclusive run
exit `0` instead of `2`. The default is `--no-suppress-errors`: a scanner that
stopped running must not make a build green unless the operator asked for it.
The comment and the summary still report `inconclusive`, and the summary adds
`verdict.errorsSuppressed: true` and `verdict.processExitCode: 0`. The flag does
not change a policy failure (`1`) or a usage error (`3`). `2` remains the actual
exit for a finding-policy block that also has execution errors.

`execution.errors` in the `arniko.ci/2` summary records named execution failures:
`scanner_failed`, `parser_error`, `source_error` and `canceled`. Each includes the base or head
side, native source or scanner identifier, diagnostic and available native codes.
A partial parser or per-source timeout error stays an error even when the same
report supplies usable findings. A failed scanner is an error too, including when
both comparison-side runs failed alike; absence of findings never converts it
to an execution pass. Those errors make the outcome inconclusive and exit `2`
under the closed default when a finding policy is requested; suppression only
changes the process exit, keeping `execution.errors` and `verdict.exitCode: 2`
in the summary.

These native outcomes do not prove complete file coverage, complete rule coverage
or semantic equivalence with a supplier implementation. Target non-coverage stays
in `notCompared`, separate from source errors. An unfamiliar source error retains
its diagnostic without being relabelled. Only an explicitly advisory level is a
warning; a structured error at an error, unknown or absent level fails closed,
including when its type is `MATCH_INSUFFICIENT_RULE`. Available native type,
code, level, rule ID and path are retained. A diagnostic with no usable source
ID is kept against the explicit label `(no native source ID recorded)`, never
dropped or assigned an invented source name. A timeout names the configured bound
when the wrapper records it; an operator cancellation is reported only when the
orchestrator records `cancelled`, not inferred from every failure. See
`docs/decisions/0063-ci-execution-outcome-suppression.md`.

`execution.errors: []` is only this projection's lack of named errors. It is not
proof of complete coverage or of any particular successful finding transition.
`CiResult` retains it separately from the findings document; independent
`CiScan` implementations may use it without extending `arniko.findings/2`.
When the projection is empty, the existing finding and coverage gate remains
unchanged, including unchanged findings and unchanged successful input.
`--fail-on none` remains report-only, including its existing exit behavior; its
summary records execution errors and `policy.inconclusive` reasons rather than
silently turning them into a finding policy.

`2` is not a failure of the pull request and not a pass. It is the outcome when a
comparison cannot be made honestly:

- the head scan did not complete;
- no scanner completed at head, so there are no head findings to judge;
- nothing the change touched was read by a completed scanner — an empty result
  that is empty because nothing looked;
- the two trees differ and no completed scanner read a file this comparison could
  use on either side. "No finding" is then the whole of what an unreadable
  repository can say;
- a scanner completed against the base and did not complete at head;
- the head run could not repeat a reachability analysis the base run performed;
- a finding left the head scan with nothing showing it was fixed — see the
  `Not verified` section below.

A pipeline that treats only `0` as success gets the behaviour this command exists
for: a scanner that stopped running cannot turn a build green.

## The fail policy

`--fail-on <state>[:<severity>][,...]`. The severity is a floor: `exploitable:high`
fails on a critical or a high exploitable finding. A bare state means any
severity. `none` turns the gate off: the run reports, exits `0`, and records the
reasons a gate would have declined to answer under `policy.inconclusive`.

Under `none`, exit `0` means "not judged", not "nothing found". A pipeline that
reads only the status code cannot tell those apart, so read
`verdict.outcome: not_gated` in the summary when it matters.

The default is `reachable:critical` — a critical finding the analysis walked a
path to. It is not `exploitable`: that state needs executable proof, no scanner
produces proof, and this command does not run a verification, so a default naming
it would never fire. A policy that names `exploitable` says so on stderr and is
right for a pipeline that runs `arniko verify` first.

```
--fail-on reachable:critical                        # the default
--fail-on exploitable:critical,reachable:critical   # a pipeline that proves findings
--fail-on present:critical                          # breadth, on the scanner's word alone
--fail-on unknown                                   # refuse to merge code nothing analysed
--fail-on none                                      # report only
```

A state the policy names that the run cannot produce cannot fire, and `arniko ci`
does not guess on your behalf: read the state words in the comment. States move
in this order of urgency — `exploitable`, `reachable`, `present`, `unknown`,
`unreachable`, `not_applicable` — and a policy on `present` covers more than a
policy on `reachable`.

Rules are evaluated against the head state of a finding, so a state the policy
does not name can never fail a build. That is why a finding that moved from
`exploitable` to `unreachable` passes a policy that names `exploitable`.

`--scope diff` (the default) judges only findings that are new or whose state
changed. `--scope head` judges every finding at head, which fails a build on
pre-existing findings too and is what a release gate wants rather than a pull
request gate.

## What the comparison says

| Kind | Meaning |
| --- | --- |
| Introduced | The head scan has it, the base scan did not, and something at base shows it arrived with this change: the file is absent from the base tree, or the scanner that reports it completed against the base and did not report it there. |
| Not proven introduced | The head scan has it and the base scan did not, with nothing showing the base run could have found it: the base scanner skipped, failed, was never requested, or was not wired for the file's kind. Never counted as introduced. |
| State changed | Both scans have it and the state moved. Reported as `improved` or `worsened` — unless the head run knew less, in which case it is **not comparable** and no direction is claimed. |
| Resolved | The base scan had it, the head scan did not, and something at head shows why: the file is gone, or the scanner that reported it completed and did not report it again. |
| Not verified | The base scan had it and the head scan did not, with nothing showing it was fixed: the scanner skipped, failed, or was not requested, or its file never reached the scanners. Never counted as resolved, and it makes the gate inconclusive. |
| Unchanged | Matched, same state. Counted, listed in the summary, not in the comment. |

The evidence rule is the same on both ends of the comparison. A disappearance is
resolved only when something shows the defect is gone. An appearance is introduced
only when something shows the base run looked and did not find it. The two failures
are different, and both matter.

Calling a fix a fix on no evidence hides a live defect. Calling a pre-existing
finding new sends a reviewer to code nobody changed.

A diff-aware peer scanner calls a finding new when the baseline scan did not report
it. A diff-informed analysis reports the alerts whose lines are inside the
pull request diff. Both treat the two scans as equally able to see, and neither
says what each one could not read. `Not proven introduced` is that sentence.

The gate judges the head state and does not use this distinction. A critical
reachable finding fails whether or not the base run can say when it arrived, so an
unproven appearance cannot pass a gate by being unproven.

Identity across commits is scanner, rule, file and title, then excerpt, then
message, then nearest line. A finding that moved down forty lines is the same
finding; the contract's `fnd_` id hashes the line, so it is not used for matching.

Two disappearances are never merged, because they mean opposite things:

```
Resolved:      src/gone.ts is gone at head, so the code the finding was about is no longer in the tree.
Not verified:  the scanner betterleaks was skipped at head (betterleaks: not found on PATH), so the
               finding is neither resolved nor reproduced.
```

Renames are not detected. A file moved from `src/old.ts` to `src/new.ts` with its
finding intact appears as one resolution and one introduced finding. That is the
honest reading of the evidence this command has, and the comment says so whenever
the change removed and added a path.

## Not compared

Every comment has a `Not compared` section, and it is a list rather than a silence.
It names:

- the changed files one run read and the other did not, so a finding in them cannot
  be called introduced;
- the changed files no run read on either side;
- the changed files of a kind no scanner in this run is wired for, or inside a
  directory Arniko skips, which nothing here compared either;
- the scanners that completed on one side only, with the other side's own reason;
- the paths the change removed and added, when a rename is the likely cause.

When there is nothing to name, the section says so in one sentence. A reader then
never has to decide whether a missing bullet means nothing was skipped or nobody
checked.

```markdown
### Not compared
- 1 file this change touched was read at head and not at base, so a finding in it cannot be called introduced: src/legacy.ts.
- 2 files this change touched were read by no scanner on either side, so nothing here says what changed in them: infra/main.tf, infra/vars.tf.
- 1 file this change touched is of a kind no scanner in this run reads, or inside a directory Arniko skips, so nothing here was compared in it: assets/logo.png.
- The scanner bandit completed against the base and not at head (failed, exit nonzero: "boom"), so a finding it reported at base is not verified and one it would report at head was not looked for.
```

The same lists are in the summary as `notCompared`.

## The introduced report

`--only-introduced` narrows the comment to what the change introduced: findings
with base evidence, and states the change made worse. Findings whose base run never
read them still appear, under `Not proven introduced`, because withholding them
would be the false clean in the other direction.

The narrowing is a view and nothing else. The summary file records `report:
introduced` and keeps every finding either scan reported. The SARIF projection is
never narrowed. Code scanning closes an alert whose result stops appearing, so
closing a pre-existing finding because a comment was filtered would be a false
clean with a long memory.

## Coverage

Every comment carries three lines, and the summary carries the same numbers. Both
trees are counted, because a comparison has two legs and either one can be short.

```
Scanners: 4 of 6 completed at head; 2 scanners did not finish: trivy (skipped, binary missing: "trivy: not found on PATH"), bandit (failed, exit nonzero: "...")
Files at head: 412 of 448 files in the head tree were read by a completed scanner; 36 were not: 30 in kinds only a scanner that did not complete reads (.kt, .rb), 6 that are not text (.png, .woff2)
Files at base: 400 of 448 files in the base tree were read by a completed scanner; ...
```

A fourth line appears when the files this change touched were not read:

```
Changed: the one file this change touched was not read by a completed scanner (ts).
```

that line is what the gate refuses to pass on. Only a change where *every*
touched file went unread makes the gate inconclusive. A repository with one
permanently unsupported kind would otherwise fail every build that touches it,
and a partial gap is already visible in the file census above it.

A submodule is its own cause. `git archive` leaves it out because a gitlink is a
pinned commit and not a tree here, so the census counts it under `submodule` rather
than blaming `.gitattributes` for it. A moved pin is a change like any other, and
since no scanner can read one, it reaches the gate as a change nothing read.

`git archive` honours `export-ignore` in `.gitattributes`, so a committed file
can be absent from the tree the scanners read. Coverage is measured against what
was unpacked, not against what the commit lists. Those files are counted under
`not_unpacked`, a change to one of them counts as a change nothing read, and a
finding in one is **not verified** rather than resolved. Deleting a file and
`export-ignore`-ing it are different facts and are reported as different facts.

A file counts as **read** when a scanner that completed is wired for its kind —
source, infrastructure configuration, dependency manifest, or prose. A manifest
is its own kind because `requirements.txt` is prose by its extension and a
dependency list in fact. A table that called it prose would deny that trivy
read it. The table of which scanner reads which kind lives in `src/ci/census.ts`
and a test holds it equal to the scanner registry.

An adapter cannot be added without deciding which files it reads. Files in a kind
no registered scanner reads, files that are not text, and paths Arniko skips as
vendored or generated are all counted and named, not silently dropped.

Which files a *specific* finding was read in also decides whether its absence is a
fix, and whether its presence is news. If the file is still present but its
reporting scanner completed without being wired to read it, the finding is not
verified at head and not proven introduced at base.

## SARIF

`--sarif <file>` writes SARIF 2.1.0 for the head scan, for
`github/codeql-action/upload-sarif`.

- The state is a result property, `arniko/state`, never a level and never a
  suppression. `unreachable` and `unknown` stay visible alerts: they are
  statements about the analysis, and hiding them is how a scan that stopped
  looking looks like a fix.
- A suppression is written only for a finding a **policy rule** excluded — the
  `not_applicable` state, whose `stateSupport.ref` names the rule. The
  justification carries that rule id.
- Each result also carries `arniko/change` (`new`, `state_changed`, `unchanged`)
  and `arniko/previousState`, so an alert shows whether it arrived with the branch.
- The run's invocation names every scanner that did not complete, with the cause
  and the tool's own words. An upload from a run with a missing scanner is marked
  with that gap rather than closing the alerts it did not check.

## Policy rules

`--policy <file>`, or `ARNIKO_POLICY_RULES` in the environment. The format is
[policy-rules.md](./policy-rules.md).

A rules file inside the repository is read from **each commit**. A pull
request that adds an exclusion therefore shows up as a change in policy,
`Present → Not applicable (improved)`, instead of hiding the findings it
excludes. A rules file the operator keeps outside the repository is one policy
for both sides, which is what it means.

A rule that suppresses a finding does not delete it here. The finding is kept as
`not_applicable` with the rule named, which is also why a suppression never reads
as a resolution. A suppressed finding loses any executable proof it carried. The
resolver reads a proof before an exclusion, and a proof about code the policy has
taken out of scope is no longer a claim we make.

## Workflow templates

`arniko ci --template <name>` prints a CI workflow for one provider or adapter.
Write it to the path the command names on stderr, or pass `--output`.

```sh
arniko ci --template github > .github/workflows/arniko.yml
arniko ci --template github --output .github/workflows/arniko.yml
```

| Name | File | What it runs |
| --- | --- | --- |
| `github` | `.github/workflows/arniko.yml` | GitHub Actions pull request check |
| `gitlab` | `.gitlab-ci.yml` | GitLab CI/CD merge request check |
| `jenkins` | `Jenkinsfile` | Jenkins declarative pipeline |
| `bitbucket` | `bitbucket-pipelines.yml` | Bitbucket Pipelines pull request and main steps |
| `buildkite` | `.buildkite/pipeline.yml` | Buildkite pipeline step |
| `circleci` | `.circleci/config.yml` | CircleCI job and workflow |
| `azure` | `azure-pipelines.yml` | Azure Pipelines pull request and main steps |
| `docker` | `arniko-ci-docker.sh` | direct Docker adapter using the published image |
| `package-install` | `arniko-ci-package-install.sh` | package-install adapter for a custom CI job |
| `generic` | `arniko-ci-generic.sh` | plain shell script for any provider or self-hosted runner |
| `schedule` | `.github/workflows/arniko-schedule.yml` | scheduled full scan (GitHub Actions) |

The template pins the release tarball and checks its sha256 before npm sees it.
It embeds the `--fail-on` policy and the `--tools` list you pass.
`--schedule <cron>` sets the cron for `schedule` (default `0 3 * * *`) and adds a scheduled job to `github` and `gitlab`. The cron is validated in UTC.
An unknown name exits `3` and lists the names that exist.

A template is a starting point, not a hosted integration. It creates no
credentials and configures no app policy. The provider's runner executes it.

## In a pipeline

The install step takes the tarball from `ARNIKO_TARBALL_URL` and checks the sha256
the release published for it before npm sees the file. That variable is a
repository variable on GitHub and a CI/CD variable on GitLab. Point it at the GitHub
release (`https://github.com/Dirgha-AI/arniko/releases/download/v0.4.1`), or at
the mirror an air-gapped estate serves it from. The
step refuses to run without it, because an unpinned `npm i -g` installs whatever
`latest` happens to be and a guessed URL installs nothing at all.

```yaml
permissions:
  contents: read
  security-events: write
  pull-requests: write

steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - name: Install Arniko 0.4.1
    env:
      ARNIKO_TARBALL_URL: ${{ vars.ARNIKO_TARBALL_URL }}
      ARNIKO_TARBALL: dirgha-arniko-0.4.1.tgz
      ARNIKO_SHA256: a65b85608d4801126bbaf762533a594e9cb1076a265c3bec73e15dba0a8e174f
    run: |
      set -euo pipefail
      : "${ARNIKO_TARBALL_URL:?set the repository variable ARNIKO_TARBALL_URL to the URL that serves $ARNIKO_TARBALL}"
      curl -fsSL "$ARNIKO_TARBALL_URL/$ARNIKO_TARBALL" -o "$ARNIKO_TARBALL"
      echo "$ARNIKO_SHA256  $ARNIKO_TARBALL" | sha256sum -c -
      npm install -g "./$ARNIKO_TARBALL"
  - id: arniko
    run: |
      arniko ci --base origin/${{ github.base_ref }} --head HEAD \
        --fail-on exploitable:critical,reachable:critical \
        --sarif arniko.sarif --summary arniko-ci.json --output comment.md
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with: { sarif_file: arniko.sarif }
  - uses: actions/github-script@v7
    if: always()
    with:
      script: |
        const fs = require('fs');
        const body = fs.readFileSync('comment.md', 'utf8');
        await github.rest.issues.createComment({ ...context.repo, issue_number: context.issue.number, body });
```

`fetch-depth: 0` is required: the base commit has to be in the clone.

The job fails on any non-zero exit: `1` (policy matched), `2` (inconclusive) or `3` (could not run). To report a failure without failing the job, run
the step with `continue-on-error: true` and read the code from
`steps.arniko.outputs` — but a gate that cannot fail is not a gate.

## Summary file

`--summary <file>` writes canonical, deterministic JSON:

```
schema           arniko.ci/2
base, head       source {kind, label, id}, scanId, status, severity counts, state counts,
                 per-scanner coverage, files {total, analysed, notAnalysed, gaps[]}
report           full | introduced
changes          counts, new[], stateChanged[], disappeared[], unchanged
files            comparable, changed { total, unread[], unreadAtBase[], unreadEverywhere[] }
notCompared      baseUnread[], headUnread[], unreadBoth[], removed, added,
                 scannersOnlyAtBase[], scannersOnlyAtHead[]
policy           failOn, rules[], scope, matched[], inconclusive[]
rules            source, applied[]
verdict          outcome (pass | policy_failed | inconclusive | not_gated), exitCode
```

Every entry in `changes` carries `change`, `direction`, `disposition`, `appearance`,
`evidence`, `reason`, `severity`, `state`, `previousState`, `file` and `line`.
`state` is the head state when there is one and the last observed state for a
disappearance. `disposition` is set for a disappearance and `appearance` for an
appearance; `evidence` holds whichever of the two applies.

`files.comparable` is the number of files the comparison could read. A completed
scanner was wired for the path at head, and either the change added it or the base
run was wired for it too. It is the denominator an empty result has to carry. When
it is zero and the two trees differ, the comment says the comparison established
nothing and the run exits `2`.

Version 2 replaced `base.ref`/`base.commit` with a source, because a side can be a
directory and a directory has no commit. A reader that keys on `arniko.ci/1`
fails loudly rather than reading the new fields as absent data.
