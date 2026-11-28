# Arniko loops

A **loop** is a durable security objective over a repository, and the arithmetic
that says whether it is being met. It is not a dashboard and not a project plan.
Its subject is one artefact Arniko already produces and no other scanner can:
a finding moving between `exploitable`, `reachable`, `present`, `unreachable`,
`not_applicable` and `unknown`, each state carrying the evidence that state
requires.

The loop's unit of progress is therefore not "findings closed". It is:

> a finding proven exploitable on commit A is proven unreachable on commit B,
> with the analysis that excluded it recorded in the second document.

That sentence is a claim a third party can re-derive from two files. It is the
shape of evidence an auditor asks for at retest time, and it is the reason a loop
belongs in this product: the contract already makes the claim checkable, so the
loop only has to do the arithmetic and keep the sequence.

**Status:** specification, plus a spike that ships in this branch —
`arniko loop report --base <scan.json> --head <scan.json>` and
`arniko loop verify --journal <file>`. §8 lists exactly what the spike does and
does not do.

---

## 1. What we take from the Stitch Loop, and what we refuse

The reference is Google's Stitch Loop: a workspace, mid-to-long-term objectives,
KPIs, tasks, evidence, solutions, tracked after release. Six of its eight parts
transfer to a scanner. Two do not, and taking them would make this a project
manager's dashboard with a security word in the title.

| Stitch element | Here | Why |
|---|---|---|
| Workspace | **Kept**, narrowed to repositories, branches, deployment context and the context documents that change an answer | A loop has to say what it is about or its numbers mean nothing |
| Objectives | **Kept**, as a predicate over two documents rather than a target number | "No finding ever proven exploitable is still claimed" is checkable; "reduce risk by 30%" is a negotiation with whoever writes the number |
| KPIs | **Kept**, with a fixed formula, a data source and a stated direction of improvement | §3, including the anti-gaming rules, which are the hard part |
| Tasks | **Kept**, derived mechanically, success condition is a state change with its required evidence | §4 |
| Evidence | **Kept**, and made tamper-evident by a hash chain | §5 |
| Solutions | **Rejected as a concept** | We do not build or ship the fix for the customer's product. A "solution" here would be a patch suggestion with no tests, no reviewer, and no owner — exactly the confident-sounding artefact this repo exists to replace |
| Post-release tracking | **Kept**, as "which commit did this claim rest on" | The loop's diff target is a commit, not a release date; a date is not evidence |
| Roadmap / dependency graph across workstreams | **Rejected** | A scanner has no visibility into delivery plans. Any such graph would be invented |

The line that makes the whole thing defensible: **nobody else has state
transitions.** A bug counter can say "3 findings closed". It cannot say "this
one was proven reachable by an analysis, and is now proven out of reach by an
analysis, and here are both documents". Only a product that resolves
reachability deterministically and records the support for every state can write
that sentence.

---

## 2. The workspace

A loop is scoped to:

```ts
interface LoopWorkspace {
  repository: string;            // owner/name, and the scan target path inside it
  branches: string[];            // which refs the loop follows, e.g. ['main']
  deployment: 'internet' | 'internal' | 'unauthenticated' | 'unknown';  // what exposure the loop assumes
  context: ContextSource[];      // documents that can change an answer: see the table
  objective: Objective;          // §3
  budget: { scansPerChange: number };  // what the loop is allowed to cost
}
```

### 2.1 What the scanner can use today

Nothing in this list needs new ingestion. Each entry names the module that reads
it.

| Context | Read by | Reaches the loop how |
|---|---|---|
| Source tree at a commit | `arniko scan --target`, `src/graph/indexer.ts` | the documents' `findings[]` and states |
| Call graph and value flow | `src/graph` through `ReachabilityProvider` (`src/judge/types.ts`) | `stateSupport.kind: graph_path \| graph_analysis`, and the `analysisId` in `ref` |
| Executable proof | `src/verify` (`arniko verify`) | `stateSupport.kind: executable_proof` |
| Policy exclusions | `src/detectors/ruleEngine.ts`, `ARNIKO_POLICY_RULES` | `state: not_applicable` with `stateSupport.ref` naming the rule |
| Scanner set and health | the adapters' `ScannerReport`, `coverage` | the census, and the comparability gate (§3.4) |
| Deployment topology | `src/context` (compose, Kubernetes, Dockerfile), `src/scoring/exposure.ts` | **not in the contract document.** It lives on the scan record's `riskContext`. See §9 |

Two of these are what make the loop work at all: the graph's `analysisId` is the
identity of the analysis that excluded a finding, and the exclusion rule id is
the identity of the decision that did. Both are already in `stateSupport.ref`.

### 2.2 What needs new ingestion

| Context | Why a loop wants it | State |
|---|---|---|
| Manifest / lockfile as an answer-changing input | A dependency finding is `not_applicable` because the vulnerable function is never called by the version pinned here. Today the graph answers this from code; a manifest says it directly | **not ingested.** `arniko sbom` produces CycloneDX from the lockfile, but no judgement reads it |
| SBOM with integrity hashes | The evidence that the component set on commit B is the one that was analysed | **partially.** `src/compliance/sbom-generator.ts` writes CycloneDX; nothing joins it to a document |
| Threat model / data-flow assumptions | Turns "reachable" into "reachable from an untrusted boundary, which the model says exists here" | **not ingested, no format.** Do not invent one; a free-text threat model is not evidence |
| Previous audit / accepted risk with an owner and an expiry | Distinguishes a reviewed exclusion from an accident, and gives `not_applicable` a second source | **not ingested.** `policy-rules.md` has rules with `description` but no owner or expiry |
| Commit identity, branch, build | The loop's diff target | **not in the document at all.** The spike takes it on the command line and records it in the journal (§8) |

The honest summary: a loop today can be built entirely out of code analysis,
policy rules and scanner census. Every entry in §2.2 is a real gap, and §9
proposes the smallest contract change that closes the most important one.

---

## 3. The objective and the KPI tree

### 3.1 The objective is a predicate, not a target

```
objective: for every finding F in the base document
           where F.state ∈ {reachable, exploitable},
           the head document either
             (a) holds F in state unreachable      with stateSupport.kind = graph_analysis,
             (b) holds F in state not_applicable   with a named exclusion rule,
             (c) holds F with a weaker claim       (present / unknown) and the loop records
                                                    it as evidence_regressed, or
             (d) does not hold F, and the pair proves the retirement
                 (scanner completed, file present at head, or file deleted at head).
```

`arniko loop report` evaluates this and prints one line: met, or the count of
violations with their finding ids. This is why the objective is not a number. A
number invites the question "how do we hit it", and the answer to that question
is almost always "report less". A predicate invites "which findings violate it",
and the answer is a work item.

The KPI tree measures the distance to the predicate and its rate of change. It
never substitutes for it.

### 3.2 The movement vocabulary (the data source for every KPI)

Two documents are compared finding by finding. Two independent axes decide what
a pair of states means (`src/loop/states.ts`):

- **determination** — how much of the question is settled: `unknown` 0,
  `present` / `not_applicable` 1, `reachable` / `unreachable` 2, `exploitable` 3.
- **reach** — what is claimed about an attacker arriving: `unreachable` /
  `not_applicable` 0, `unknown` / `present` 1, `reachable` 2, `exploitable` 3.

The pair is then classified into exactly one kind (`src/loop/transitions.ts`):

| Kind | Condition | Counts as progress |
|---|---|---|
| `narrowed_proven` | head is `unreachable` and base was not | yes |
| `narrowed_excluded` | head is `not_applicable` and base was not | no — a decision, not code |
| `evidence_strengthened` | determination rose, reach not claimed | no |
| `evidence_regressed` | determination fell | no — this is a defect |
| `escalated` | head claims reach and base did not | no |
| `widened_new` | in head only | no |
| `retired_observed` | gone; its scanner completed and its file is at the head commit | no |
| `retired_deleted_file` | gone because the file is gone at the head commit | no |
| `retired_unverified` | gone and nothing here can tell a fix from a blind spot | no |
| `retired_unobserved` | gone while the scanner that reported it did not complete | no |
| `held` | no change on either axis | — |

Three of these exist only to keep other rows honest. `evidence_regressed` is what
stops "the graph stopped running" from reading as "we fixed it". `retired_unobserved`
is what stops "the binary was missing" from reading as "we fixed it".
`retired_unverified` is what stops an unproven retirement from being claimed at
all.

### 3.3 The KPI tree

The headline is **narrowing rate**. Every sub-KPI is a fraction with its
numerator and denominator in the report, so a reader recomputes it.

| KPI | Formula | Source | "Improved" means |
|---|---|---|---|
| **narrowing rate** | `narrowed_proven / movements`, where `movements` is every transition that is not `held` | `transitions[]` | the share of everything that moved which moved from a claimed route to a proven absence — rising while coverage retention holds |
| analysis rate | `analysed(findings) / findings` | `findings[].state` | more findings settled by code analysis, counted over *all* findings, not the analysed subset |
| determination rate | `Σ determination / (3 × findings)` | `findings[].state` | the same question weighted continuously, so a `present`→`unknown` slide is visible |
| proof rate | `exploitable / (exploitable + reachable)` | `findings[].state` | of the routes that are claimed or demonstrated, more are demonstrated |
| coverage retention | `|completedIds(base) ∩ completedIds(head)| / |completedIds(base)|` | `scanners[]` | nothing that ran once stopped running |
| exclusion share | `not_applicable / findings` | `findings[].stateSupport.ref` | falling, or rising with a reviewed rule |
| time to narrowing | median days, base scan → head scan, over findings that narrowed | `scan.completedAt` on both documents | falling, with the censored count reported |
| findings by class | absolute counts per CWE (or category, or scanner:rule), with analysed / claimed / narrowed / appeared / retired per class | `findings[].cwe` | a class narrows while its absolute count does not fall — never a class that shrinks because the scanner stopped reporting it |

`narrowing rate` uses `countsForKpi` to keep heuristic pairings out of the
numerator, but every movement stays in the denominator.

### 3.4 The hard part: "improved" that cannot be gamed by reporting less

The cheap way to improve any security metric is to find less. Five defences, in
order of how much they matter:

**1. The denominator is movement, not findings.** `narrowing rate` divides by
every transition that is not `held` — appearances and retirements included. A
commit that fixes one finding and introduces one route scores 1/2, not "1 fixed,
0 open". A commit that stops reporting findings does not shrink the denominator;
the retirements land in it.

**2. The comparability gate.** Every KPI carries `comparable: boolean`. It is
false when any scanner that completed on the base document did not complete on
the head one, and the report names the scanner
(`src/loop/kpi.ts`, `comparability()`). A value under a broken census is printed
and cannot be described as an improvement. This is the one defence that cannot be
argued around, because the document itself states which scanners ran.

The gate deliberately does *not* fire when the analysis stopped but the scanners
held. Turning the graph off turns a `reachable` into a `present`, which the table
records as `evidence_regressed` and the analysis rate shows falling — the rates
can see that loss, so the gate is reserved for the loss they cannot see.

**3. No KPI uses the risk score.** `risk` is a triage aid and is excluded from
the tree by construction: a severity relabel moves it, and a relabel is not a
code change.

**4. Exclusions are counted with their rule.** `not_applicable` is never free:
`exclusion share` rises with it, and a rule id that appears in the head document
and not the base one produces a `review-exclusion` task. The count and the rule
list are in the same report, so the two readings cannot diverge.

**5. Censoring is reported, not dropped.** `time to narrowing` prints the number
of findings that have not narrowed yet beside the median, so the figure is not a
median over whatever happened to close first.

A sixth defence is available and not yet built: a **findings floor** — the base
document's finding count per scanner, checked against the head's, with a
`widened_new` burst flagged as a regression of the scanner rather than of the
code. It needs a per-scanner history the journal can already supply after a few
runs (§9).

---

## 4. Tasks

Each task is one state change with the evidence that state requires
(`src/loop/tasks.ts`). None is written by hand and none reads "fix the
vulnerability".

| Kind | Derived from | Success condition | Priority |
|---|---|---|---|
| `contain-escalation` | `escalated`, or `widened_new` arriving `reachable`/`exploitable` | the finding is `unreachable` with `graph_analysis`, or `not_applicable` with a named rule | 1 |
| `restore-analysis` | `evidence_regressed` | the finding is back in its base state, with that state's support kind (`executable_proof` for `exploitable`, `graph_path` for `reachable`, …) | 1 |
| `make-analysable` | any head state `unknown` | the file is analysable and the finding is settled by the graph | 2 |
| `restore-scanner` | a scanner lost between the documents | that scanner reports `completed` with a version and a duration | 2 |
| `settle-retirement` | `retired_unverified`, `retired_unobserved` | the finding is re-reported and the commit named, so the retirement is `observed` or `deleted_file` | 2–3 |
| `determine` | any head state `present` | `graph_path` or `graph_analysis` replaces the scanner report | 3 |
| `review-exclusion` | an exclusion rule in head and not base | the rule stays with a recorded rationale, or is removed | 4 |

Two properties make the list usable rather than decorative:

- **Idempotent.** `task_` ids are a digest of the kind, the target and the wanted
  state, so re-deriving the same pair re-derives the same ids. A tracker can
  distinguish "still open" from "new".
- **Bounded by disagreement.** A finding that already sits where the loop wants it
  proposes nothing. The reward for settling a finding is silence.

The priority order is a policy statement: restore what was known, contain what is
claimed, restore what looks, then determine.

---

## 5. Evidence

### 5.1 What is stored

| Item | Where | Immutable because |
|---|---|---|
| The two contract documents | wherever the caller keeps them (CI artefact, object store) | schema-validated; deterministic bytes; `findingId` derived from content |
| The digest of each document | the report, and the journal entry | `sha256` over the canonical form (`src/contract/canonical.ts`) |
| The transition table and KPI arithmetic | the report (JSON or text) | recomputable from the two documents and the flags; no state of its own |
| Repository, commit, and whether the commit resolved | the report and the journal | the report re-checks the commit with `git rev-parse` and the file's existence with `git cat-file` when `--repo` is given |
| The journal | append-only JSON Lines, one line per report | chained: each entry's `hash` covers every field it holds, including `previous` |

A single report is a claim about one pair of documents. The journal is what turns
a series of reports into a sequence with an order, which is the minimum an
auditor needs: which document came first, what it was about, and whether anything
between them was edited.

### 5.2 How it is made tamper-evident

```
entry = { seq, at, repository, commit, document: {path, digest, scanId, completedAt}, previous, hash }
hash  = sha256(canonicalJson(entry without hash))
```

`arniko loop verify --journal <file>` recomputes every hash, checks that each
entry links to the one before it, and re-digests each document that is still on
disk. It catches:

- an edit to any field of any entry (hash mismatch);
- a removed entry (the next entry's `previous` no longer matches, and the
  sequence numbers skip);
- a reordered journal (same);
- a document edited after it was recorded (digest mismatch).

It does **not** catch a journal written from scratch by something that computes
the same hashes, or a document produced by hand. Nothing short of a re-run can
tell a document a scan produced from one a person wrote, and the report says so
in its boundary block rather than implying more.

`appendJournal` refuses to append to a chain that does not verify. Writing a new
link onto a broken chain would launder the break.

### 5.3 The compliance artefacts

Two obligations are regularly cited for this material, and it is worth being
precise about what our artefact actually is.

- **PCI DSS** — the artefact is retest and remediation evidence for the
  vulnerabilities a scan raised: which finding, at which commit, what the retest
  concluded, and what analysis supports that conclusion. Note that PCI DSS v4.0
  **11.4.4** is the *service-provider segmentation penetration-test* requirement
  (internal testing to validate segmentation controls); the obligations this
  material serves are closer to **6.3.3** (protecting components from known
  vulnerabilities, with the remediation window) and **11.3.x** (vulnerability
  scan retest evidence). Quote the artefact obligation, not the number, until the
  customer's QSA has confirmed the mapping — this document does not assert one.
- **Ofgem NIS guidance v3.0 §5.4** — a CAF outcome needs a rationale and evidence
  per outcome, director-signed. The `retired_unobserved` and `not_applicable`
  rows are the interesting ones there: they are the honest record of what was
  *not* claimed, which is exactly what a signed rationale has to contain.

What makes this material usable for either is that every row points at a commit,
a document digest, and the analysis id or rule id behind the state. A reader
never has to trust the loop's summary.

---

## 6. Proposals, never silent edits

The boundary, in the same three parts the product uses everywhere:

**What it did.** Read two contract documents that validated against
`arniko.findings/2`; paired N findings by id or by content; classified M
transitions; computed the KPI arithmetic over that movement; derived the tasks the
movement implies; checked each retirement against a named commit when a repository
was given.

**What it did not do.** Ran no scanner. Changed no file in the repository. Opened
no pull request and filed no issue. Applied no task. Scored nothing — the risk
model is a triage aid and no KPI uses it. Nothing in `src/loop` writes to a
repository except the journal, which is the loop's own file and not the
customer's tree.

**What it could not analyse.** Named in the report, from the documents
themselves: each scanner that did not complete and its reason; each analysis that
was registered once and not twice; every retirement that cannot be told from a
blind spot; every finding left `unknown` with the refusal that produced it; the
count left `present` with no route answer; and, when no repository or commit was
named, the fact that no retirement was checked against either.

A loop **proposes**; a human merges. The three integrations that exist in v1
(§7) deliver proposals into a place a human already reviews — a pull request
comment, an issue, a chat message — and never push, comment on a line of code as
if it were a reviewer, or close anything.

---

## 7. v0 versus theatre

| Capability | Decision | Reasoning |
|---|---|---|
| `arniko loop report --base --head` | **v0, shipped** | The engine. Everything else is a transport for this |
| `arniko loop verify --journal` | **v0, shipped** | Without it, "tamper-evident" is a word |
| MCP tool `arniko_loop_report` | **v0.1** | Cheap: the JSON report is already the tool's output shape, and MCP is the path for every other integration |
| GitHub: comment the report on the pull request that moved the number | **v0.1**, one integration | The diff that changed a number is the natural place for it to be read |
| One issue tracker: open `contain-escalation` and `restore-analysis` tasks | **v0.1**, one integration | Tasks are proposals; a tracker is where proposals are triaged |
| One chat surface: the weekly movement line | **v0.1**, one integration | A digest, not a dashboard |
| Any further integration (Sentry, Jira + Linear both, Slack + Teams both, SIEM) | **MCP only** | The product's rule: an integration is written once, by whoever needs it, against the contract. Three first-party integrations is the ceiling |
| Dashboards, trend graphs, a "security score" tile | **Theatre, refused** | A chart of a number whose formula is off-screen is the artefact this product replaces. The numbers are printable, and printable is enough |
| Self-improvement claims ("the loop learns which findings matter") | **Theatre, refused** | Nothing here learns. The classification is deterministic, tunable by a person, and re-derivable. A claim to learn would be untestable and would weaken the one property that sells |
| Auto-fix / auto-merge / auto-suppress | **Refused** | §6. A loop that suppresses its own findings is a loop that improves its numbers by construction |
| A scheduler that "keeps the loop alive" | **Not needed yet** | A loop advances when a commit lands. CI is the scheduler, `arniko scan` is the work, and `arniko loop report` is the arithmetic |

Three integrations, then MCP. No dashboards. No learning. No writes.

---

## 8. The spike

### 8.1 What the commands do

```bash
arniko loop report --base base.json --head head.json \
  --repo . --base-commit <sha-A> --head-commit <sha-B> \
  --format json --journal loop.jsonl

arniko loop verify --journal loop.jsonl
```

- `report` validates both documents with the same `contractIssues` a consumer
  uses, pairs findings (`src/loop/identity.ts`), classifies the movement
  (`src/loop/transitions.ts`), computes the KPIs (`src/loop/kpi.ts`), derives
  tasks (`src/loop/tasks.ts`), and renders through the presentation contract
  (`renderLoopReport` → `assertPresentable`), so the loop's text cannot print a
  bare severity or an alarm phrase.
- The git probes are `git rev-parse --verify` and `git cat-file -e`. Nothing else
  touches the repository.
- `--prefix` maps the scan target to the repository root when they differ;
  without it a target below the root would make every retirement look like a
  deleted file. That failure mode is why the flag exists rather than a guess.

### 8.2 A real pair, from the fixture

The fixture is a git repository with two commits, scanned by the shipped pipeline
through a stand-in `opengrep` (as `tests/graph/scan-contract.test.ts` does) and
the real code graph. Commit A has one route into a shell; commit B closes it and
opens a different one, moves a finding down its file, deletes one file, and stops
reporting one finding while its scanner keeps running.

```
arniko loop report
  base sha256:e78c7d05b75d  scan 71ea49a6-9cd  completed 2026-11-24T07:11:07.001Z  commit 9759fb32a7… verified
  head sha256:5baa2eaa21a9  scan d41a626d-61f  completed 2026-11-24T07:11:09.961Z  commit abd350c6ba… verified

MOVEMENT — 4 findings in the head document, 5 in the base one, 6 transitions
  narrowed, proven      1
  appeared              1
  retired, observed     1
  retired, file deleted 1
  held                  2
  (every other kind 0)

TRANSITIONS
  KIND                  IDENTITY  FROM         TO           LOCATION          WHY
  narrowed_proven       id        reachable    unreachable  app/service.ts:4  reach fell from reachable to unreachable, and the head state is an analysis (graph_b34291ccfd9c5e81)
  held                  id        unknown      unknown      app/legacy.rb:2   state held at unknown
  held                  content   unreachable  unreachable  app/admin.ts:9    state held at unreachable, location moved
  widened_new           none      absent       reachable    app/legacy.ts:4   not in the base document and in the head document
  retired_observed      none      unknown      absent       config/app.env:1  opengrep completed in both documents, config/app.env still exists at the head commit, and nothing was reported at this location
  retired_deleted_file  none      unreachable  absent       app/temp.ts:1     app/temp.ts does not exist at the head commit, so the code the finding named is gone

KPIs — head beside base; comparable means the census held
  KPI                 HEAD      BASE      CHANGE    FRACTION  COMPARABLE
  Narrowing rate      0.25      no value  no value  1/4       yes
  Analysis rate       0.75      0.60      +0.15     3/4       yes
  Proof rate          0.00      0.00      +0.00     0/1       yes
  Coverage retention  1.00      no value  no value  1/1       yes
  Exclusion share     0.00      0.00      +0.00     0/4       yes
  Time to narrowing   0.0 days  no value  no value  1/1       yes
  Determination rate  0.50      0.40      +0.10     6/12      yes

PROPOSED TASKS (2, priority order)
  P1  contain the escalation  app/legacy.ts:4  bring app/legacy.ts:4 to unreachable with the analysis that excludes it, or record the rule that excludes it
  P2  make analysable         app/legacy.rb:2  make app/legacy.rb:2 analysable so the code graph settles it instead of refusing it
```

`Time to narrowing` is `0.0 days` because the two fixture scans are seconds
apart. The formula is the interval between the documents, not a promise about
real code.

The same fixture, with the head scan asking for `trufflehog` on a PATH where the
binary is gone, is the case the design exists for:

```
  retired_unobserved    none      unknown      absent       config/keys.env:1  not reported, and trufflehog reported skipped in the head document, so the absence is not evidence

  Narrowing rate      0.20      no value  no value  1/5       no
  Coverage retention  0.50      no value  no value  1/2       no
  (every KPI `no`, one line:)
  every value above: not comparable: trufflehog completed on the base document and not on the head one

PROPOSED TASKS
  P2  restore the scanner     trufflehog         trufflehog reports completed on the head document with a version and a duration
  P2  settle the retirement   config/keys.env:1  re-report config/keys.env:1 with trufflehog and name the commit, so the retirement is either observed or a deleted file
```

### 8.3 What the spike does not do

- No workspace file, no branch or deployment scope, no objective evaluation
  printed as met/not-met (the transition table is the same information, but the
  predicate is not evaluated as a single verdict).
- No history beyond one pair: `time to narrowing` is the interval between the two
  documents, not the time since a finding was first observed.
- No open findings carried forward. A finding absent from both documents is
  invisible, which is correct for a pair and insufficient for a sequence.
- No context (§2.1 last row): exposure and asset value are not in the contract, so
  no KPI weights by them.
- No integrations, no MCP tool, no output other than stdout and the journal.

### 8.4 Tests

`tests/loop/`:

| File | What it holds |
|---|---|
| `transitions.test.ts` | every kind, plus the pairing cases: a content move, ambiguous sinks in one file, no cross-file inference, and two CI checkouts of the same tree under different absolute paths |
| `kpi.test.ts` | each formula, the gate, censoring, and that a heuristic pairing never reaches the numerator |
| `tasks.test.ts` | each task kind, its success condition, idempotence, and silence for a settled finding |
| `journal.test.ts` | chain, edit, removal, replaced document, refusal to append to a broken chain, and the limitation |
| `report.test.ts` | determinism, the presentation contract, the boundary block |
| `e2e.test.ts` | the fixture: four documents from the shipped scan path, both pairs, the journal, and a refusal of an invalid document |
| `fixture.ts` | the two-commit repository and the scans of it |

The e2e case takes about 19s because it runs four real scans; the rest of the
loop suite is under a second.

---

## 9. What v1 needs from the contract

Ordered by value per line changed. Each is additive, which the contract allows
within a major version (`docs/contract.md`, "Changing the contract").

1. **`workspace` on the document** — `{repository, commit, branch, dirty}`.
   Without it every loop invocation takes the commit on the command line, and a
   document cannot say what it was about. This is the single highest-value
   addition and the journal should not be carrying it alone.
2. **A file census** — `{discovered, analysed, unsupported, unparsed}` next to
   `coverage`. Today `coverage` counts scanners, so a scan that looked at half
   the tree because the walk failed reports the same coverage as one that looked
   at all of it. A loop cannot measure that, and it is the largest remaining
   blind spot in the comparability gate.
3. **`context` block** — the resolved `riskContext`: which services were found
   and their exposure band, with the manifest and line. Then a KPI can weight by
   exposure without re-reading the repository.
4. **Exclusion provenance** — `owner`, `expiresAt` and `rationale` beside a policy
   rule's id. `review-exclusion` currently asks for a review with no record of
   who answered it.

Two things v1 must not do: add a field a model writes, and add a number that
cannot be recomputed from the rest of the document.

---

## 10. Cost

`arniko loop report` starts no process, sends no token and reads two files: it is
arithmetic over documents a scan already produced. The cost of a loop is the cost
of the scans it needs, and `arniko cost --target . --diff origin/main --format
json` prices those per pull request (`perTool`, `cpuSeconds`, `wallSeconds`,
`modelTokens`, `assumptions`).

A loop with one scan per merge therefore costs one pull-request scan per merge
and nothing else. That is worth stating plainly because the alternative — a
service that re-scans on its own schedule — would be the product deciding how
often the customer's code gets examined, which is the customer's decision and
their bill.
