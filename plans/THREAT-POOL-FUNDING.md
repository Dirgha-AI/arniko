# The evidenced-vulnerability pool: a funding prospectus

Version 1.0, 24 November 2026.
Applicant: the Arniko project, maintained by Salik Shah (Dirgha AI, India).
Ask: €305,200 for twelve months, with €25,000 and €50,000 seed tiers for funders
that work in smaller grants.
Deliverable: a public, federated, signed pool of *proven* vulnerabilities for the
vital internet stack, with Arniko as its reference producer.

---

## 1. The problem

Today's vulnerability data is closed, indicator-shaped and unverifiable. That
combination is now the bottleneck, not the shortage of scanners.

**It is indicator-shaped.** The mainstream feeds answer "does this version string
appear in a list". CVE records name a product and a version range. OSV names a
package, a range and a fixed version; by design it carries no exploitability
statement — VEX is explicitly out of its schema. EPSS gives a probability that a
CVE will be exploited somewhere, and CISA's KEV catalog lists CVEs already
exploited. All four are organised around an identifier. None of them says *this
line of this repository, at this commit, is exploitable, and here is the run that
shows it*.

The gap is not academic. A version match does not mean the vulnerable function is
called; a rule match does not mean the data reaches the sink. Every serious
scanner therefore emits mostly `present`-grade findings and asks a human to
decide which ones are real. Armies of agents now emit far more of those findings
than humans can adjudicate. The queue grows; the adjudication does not.

**It is unverifiable.** A finding arrives as a claim without its evidence. You
cannot tell whether the scanner executed something or pattern-matched a string,
whether it analysed the file at all, or whether a failed analysis was reported as
a clean result. When a scanner's own run fails — empty stdout, a lost report — the
honest output is "unknown", and the common output is zero findings and exit 0.
We have fixed that specific defect in our own code and written a contract against
it, but the industry has no shared way to *prove* which of the two happened.

**The free tier of truth is being withdrawn.** Since 15 April 2026 NIST no longer
enriches CVE records universally. Enrichment is prioritised to KEV entries,
federal software and EO 14028 critical software; everything else, including all
backlogged CVEs published before 1 March 2026, moved to "Not Scheduled". NIST
enriched about 42,000 CVEs in 2025 against submissions growing 263% between 2020
and 2025. The consequence is structural: the work of deciding whether a
vulnerability is real and reachable migrates from a public database to whoever
can afford to pay for the answer. If that lands only inside commercial platforms,
the long tail — the library with four maintainers that a hospital's billing system
depends on — gets served by rumour.

**And the regulation now assumes the answer exists.** The Cyber Resilience Act's
reporting duty under Article 14 has applied since 11 September 2026: manufacturers
must report actively exploited vulnerabilities and severe incidents, through
ENISA's Single Reporting Platform, for products already on the market. A
manufacturer filing that report needs to know whether an exploited component is
actually in their product, at which version, and whether the vulnerable path is
reachable. The obligation is live. The public evidence layer it implies is not.

---

## 2. The artifact

### What a signed evidenced finding is

One record about one subject:

```
subject      purl + version + commit + content digest
rule         CWE id, rule id, rule pack name, pack version and digest
location     file path, line, and the hash of the surrounding region
state        exploitable | reachable | present | unreachable | unknown
evidence     a proof record, or a graph path, or the scanner output that produced it
provenance   producer identity, producer key id, engine name and version
signature    detached ed25519 signature over the canonical JSON of the record
custody      created_at, re_verify_by, supersedes, tombstone (if withdrawn)
```

The `evidence` field is where this differs from an advisory. For `exploitable` it
is a proof record: the sandbox image digest, the exact command, the exit code, the
hashes of stdout and stderr, the wall-clock limit and the result. A third party
can re-run it and get the same bytes. `exploitable` without a proof record is not
representable — the schema refuses it, and so does the resolver.

For `reachable` it is a recorded path: the ordered list of graph node ids from
attacker-controlled input to the sink, each node identifying its file and line.
For `present` it is the scanner output, including the scanner's status: a scanner
that did not run is a named skip with a reason, never an absence of findings.

The important property is what a query returns. Asking the pool about
`pkg:npm/foo@1.4.2` returns records whose states are distinguishable without
trusting the producer: *proven exploitable here*, *reachable by this path*,
*reported but not analysed*, *analysed and no path found*. An agent can act on the
first, weigh the second, and must not treat the third as clean or the fourth as
safe. That vocabulary — six states, each with a required kind of evidence — is the
artifact. The pool is what happens when enough producers sign into it.

### What it costs to produce one

Measured on our own pipeline, in the units the code actually uses (a proof sandbox
is capped at 1 vCPU, 512 MB and 60 s in `src/verify/sandbox.ts`):

| Step | Measured or assumed | Cost |
|---|---|---|
| Scan + code-graph reachability, one subject package, 4 rule packs | ~4 CPU-minutes | $0.001 |
| Proof attempts, up to 3 per finding, 1 vCPU at the 60 s cap | 3 CPU-minutes | $0.001 |
| Whole-pipeline compute per published finding | | **≈ $0.002** |
| Review of the record by a senior engineer, 12 minutes | assumption, see §4 | **€9.23** |

Compute at spot prices: a `c7g.xlarge` in eu-west-1 costs $0.0710/hour spot for
4 vCPU, so $0.01775 per vCPU-hour, and one CPU-minute is $0.0003. Two hundred
thousand proof attempts a year is 3,333 vCPU-hours, or **$59**.

So the honest number: **a proven finding costs about €9, and €8.90 of that is a
person deciding whether to believe the machine.** That is the whole economic case
for federation. One project cannot review a hundred thousand findings; a hundred
projects can review a thousand each.

### What it costs to serve

A record with its evidence hashes is 4 KB canonical JSON. Serving the pool is
cheap enough to be a rounding error in the budget:

| Item | Volume | Unit | Monthly |
|---|---|---|---|
| Storage, 1,000,000 records at 4 KB | 4 GB | $0.015/GB-month (Cloudflare R2) | $0.06 |
| Reads, 10M/month | 10M | $0.36/million (Class B) | $3.60 |
| Writes, 500k/month | 0.5M | $4.50/million (Class A) | $2.25 |
| Query API, 10M requests | 10M | Workers paid plan | $8.00 |
| **Total at one million findings** | | | **≈ $14** |

Because R2 charges no egress, mirroring the whole pool to a second jurisdiction
costs storage twice and bandwidth nothing. The whole public good, at a scale ten
times any existing evidenced corpus, serves for under $200 a year. The marginal
cost of another consumer is zero, which is exactly the condition under which a
commons beats a product.

---

## 3. The public-good argument

**Who benefits.** Maintainers of the vital stack get a queue of proven issues
instead of a queue of maybes, ordered by whether someone executed the exploit.
CERTs and CSIRTs get a machine-readable triage feed they can query by package and
commit rather than a mailing list of advisories. CRA-regulated manufacturers get
the reachability evidence their Article 14 reports need. Auditors and insurers get
records that survive scrutiny because they carry their run. Researchers get a
place to publish a proof with attribution instead of a blog post with a screenshot.

**What happens if nobody builds it.** The work of determining what is real follows
the money: into three or four commercial platforms, behind login, priced per seat.
That is a defensible business — it is roughly what the current market does — and
it produces three predictable losses. Small projects fall out of scope, because
nobody pays to prove a vulnerability in a library with no budget. Evidence becomes
unfalsifiable from outside, because a vendor's internal proof is not a public
record and its mistakes are not correctable by anyone else. And the CRA's
reporting duty gets met with version-string reasoning, which is to say it gets met
on paper.

**Why a commons beats a product here.** A vulnerability pool's value is the number
of independent producers whose records you can trust. A product has no reason to
let a competitor publish into it, so it converges on one producer and one
viewpoint; a commons has the opposite incentive. Our own numbers are the proof
that one viewpoint is not enough. Our recall is below the pinned upstream
pack's (§4), so a pool of Arniko records alone would be weaker than one that
also carries others' records. Federation is not a governance preference, it is
the only way the artifact gets good.

**Why now.** Three things converged this year: NIST stopped universal enrichment
in April; CRA Article 14 went live in September; and agentic scanners started
producing findings faster than humans can triage them. The first creates the gap,
the second creates the legal demand, the third creates the urgency.

---

## 4. The honest dependency on Arniko's numbers

A funder who checks will find these numbers, so they are stated here rather than
discovered later.

| Suite | Rule configuration | TPR (CWE-matched) | FPR | Status |
|---|---|---|---|---|
| OWASP Benchmark Java v1.2 (2,740 cases) | default install (`arniko-core`, `arniko-python-web`, `arniko-java-web`) | 61.3% | 8.5% | citable |
| OWASP Benchmark Java v1.2 | pinned `semgrep-rules`, opt-in | 84.6% | withheld | citable (TPR only) |
| OWASP Benchmark Java v1.2 | pinned `semgrep-rules` plus crypto pack, taint off, opt-in | 90.1% | 38.6% | citable, triage aid and not a gate |
| OWASP Benchmark Python v0.1 (1,230 cases) | default install (`arniko-core`, `arniko-python-web`, `arniko-java-web`) | 56.6% | 12.2% | record run, not in the citable set |
| OWASP Benchmark Python v0.1 | pinned `semgrep-rules`, opt-in | 15.7% | 9.4% | citable baseline |

Two figures that appeared in an earlier version of this table are withdrawn: a
registry pack's published recall and a 20-case private set scored against an
external baseline. Neither could be reproduced from this repository — no corpus,
command, date or engine version existed for either — and a number no run here
can produce does not belong in a funding plan.

Every row is a committed run in this tree; the corpus pin, rule configuration,
command, date and engine version are in
[`docs/benchmarks.md`](../docs/benchmarks.md). The default install is what a
user gets; the `semgrep-rules` rows measure somebody else's rules, which is why
they are opt-in. The Java `semgrep-rules` false-positive rate is withheld
pending a maintainer ruling, and the Python default-install run is a record
run, not a citable figure.

Read plainly: **the default install's Java recall is below the pinned
`semgrep-rules` pack's (61.3% against 84.6% TPR), at a lower false-positive
rate (8.5%).** On Python the default install reaches 56.6% TPR at 12.2% FPR
against the pinned pack's 15.7% at 9.4%, and that default-install line is a
record run, not a citable figure. The per-class table in
[`docs/java-first-party-recall.md`](../docs/java-first-party-recall.md) shows
where the Java default install is weakest: command injection 27.0%, hash 21.7%,
path traversal 39.8%, secure cookie 0.0%, SQL injection 50.4%, trust boundary
39.8% and XPath injection 66.7%. Crypto and weak randomness are 100.0%.

Two more facts, because they bear directly on what the pool would contain:

- **Proof coverage is low on the public suites, and zero on Java.** The
  committed Java `semgrep-rules` run attempted 250 proofs and proved none,
  because the verifier has no Java template. `proofRate` is recorded with a
  live denominator, not a blank field. The fix is a template shape, not more
  sink kinds.
- **We report our false negatives.** The suites are scored with published
  denominators, `excluded` and `unscored` are never folded into a pass, and a
  scanner that fails to run reports `unknown` rather than zero findings.

What this means for the proposal, stated without softening: Arniko cannot fill
this pool alone, and the pool must not be designed on the assumption that it will.
Our value to the pool is the contract — six states, evidence required for each,
`exploitable` gated on an executed proof — and a working reference producer that
others can copy or refute. A funder who wants a scanner that beats the pinned
upstream pack should not fund this proposal. A funder who wants the evidence
layer that the CRA, the NVD retrenchment and the agent flood all now require is
looking at it.

We also state two dependencies plainly: the CSAF 2.0 / ed25519 signing engine
(`crates/dtrack-rs`) is written and tested in Rust, but the napi binding that
reaches it from the scan path is scheduled work in the current plan, not shipped
functionality. And Arniko today is an unincorporated project maintained by one
person and a collaborator; it has no legal entity in the EU, the UK or the US, and
no audited accounts. M6 exists because of that, and several of the 105 programmes
in the companion list are conditional for the same reason.

---

## 5. Governance

The pool's credibility rests on three questions having written answers: who may
publish, how a bad record leaves, and who holds the keys.

**Who can publish.** Publishing is open to anyone who registers a key and states
who they are. There is no editorial gate on the content of a record — a gate on
records is a gate on evidence, and it recreates the problem — but there is a gate
on identity: a key is registered against a named person or organisation, a
contact, and a handling policy. `exploitable` records require the producer to have
delivered a working proof in the harness the record names, because the schema will
not accept the claim otherwise. Producers carry a reputation that is computed from
their own record history (how many of their `exploitable` records survived
re-verification) and is published as data, so a consumer can weight a record
without the pool making an editorial judgement for them.

**How items are evicted.** Four mechanisms, all recorded in a public log:

1. *Expiry.* Every record carries `re_verify_by` — 90 days for `exploitable`, 12
   months for `reachable`. Past that date the record stays queryable but is marked
   `stale`, and a query that asks for current evidence does not return it.
2. *Producer withdrawal.* A producer can sign a tombstone that retires a record.
   The tombstone is permanent and the record's history remains auditable: you can
   see that a claim was made and withdrawn, which is itself information.
3. *Dispute.* Any maintainer of an affected package can file a dispute, which
   marks the record `disputed` within 24 hours and is visible in every query. A
   three-person panel — one appointed by the funder, one elected by producers, one
   holding a maintainer seat — decides within 30 days. The panel can require a
   re-run by a named third party before restoring the record.
4. *Key compromise.* The root revokes the producer key. Every record signed by it
   is marked `untrusted` and stays published, because deleting history is how a
   trust system loses trust.

**Who holds the keys.** The pool's root index key is a 3-of-5 threshold: one share
each held by the Arniko project, the fiscal host, two independent producers, and
one CSIRT. Producers hold their own signing keys, on hardware tokens, rotated
annually with the rotation published. The key ceremony at M6 is witnessed and
recorded, and the resulting trust list is signed and mirrored in at least two
jurisdictions so no single host can rewrite who is trusted.

**Licensing and disclosure.** Records are CC0-1.0 so any tool can consume them
without a licensing review; the code is Apache-2.0. Publication follows a
coordinated window: 90 days from maintainer notification, extended to 180 on
request for critical infrastructure in energy or health. A record never contains a
weaponised payload — it contains the harness, the environment and hashes, which is
enough for a maintainer to reproduce and not enough to be a ready-made attack.
Secrets found during analysis are redacted before the record is written, which is
already a rule in our finding contract.

---

## 6. Twelve months

Each milestone has a deliverable a funder can inspect without reading code.

| # | Months | Deliverable | Done when |
|---|---|---|---|
| **M1** | 1–2 | `arniko.pool/1` specification and JSON Schema, as a profile of the existing `arniko.findings/2` contract, plus a canonical-JSON and signature validator | An independent implementer can produce a valid record from the spec alone; the validator rejects `exploitable` without a proof record |
| **M2** | 2–4 | Reference producer: `arniko pool publish`, ed25519 signing, proof-record capture, provenance chain | 5,000 records published from our own suites and sector corpus; every `exploitable` record re-runs to the same digest |
| **M3** | 3–5 | Read path: query API by purl/commit/CWE, an MCP tool for agents, and a static signed mirror that works with the API switched off | A tool can query the pool with no account; the mirror reconstructs the index byte-for-byte |
| **M4** | 4–7 | Three external producers publishing under their own keys — one scanner vendor, one independent researcher, one CSIRT — with a producer SDK | Their records appear with their signatures; Arniko is not in the loop for their publication |
| **M5** | 6–9 | Re-verification and revocation in operation: expiry sweep, tombstone handling, dispute workflow, and a published 90-day re-verification report | A stale record cannot be returned as current; a revoked key marks its records `untrusted` within one sweep |
| **M6** | 9–12 | Public-good handover: legal home (stichting or company limited by guarantee), threshold key ceremony, second-jurisdiction mirror, independent audit | The charter is signed, the host is named, the audit is published, 100,000 records are indexed |

Success measures for the year, stated so they can fail: 100,000 indexed records of
which at least 10,000 are `exploitable` with a re-runnable proof; three external
producers publishing without us; 95% of `exploitable` records surviving
re-verification; a query answered in under 200 ms at the 95th percentile from a
cold cache; and an audit that finds no record whose state overstates its evidence.

---

## 7. Budget

| Line | Basis | Year 1 |
|---|---|---|
| Lead engineer — schema, federation, signing, producer SDK | 1.0 FTE × €96,000 | €96,000 |
| Second engineer — verifier templates, curation pipeline, sector capture | 0.8 FTE × €96,000 | €76,800 |
| Independent security review and key ceremony | one firm, 2 weeks, fixed price | €28,000 |
| Legal — entity formation, data licence, trademark | | €18,000 |
| Governance — three advisory stipends at €3,000 plus facilitation | | €14,000 |
| Sector corpus production — energy, health, banking | 3 contractors × €12,000 | €36,000 |
| Infrastructure | arithmetic below | €4,800 |
| Standards and travel — CSAF/OASIS, CRA workshops | 6 trips | €9,000 |
| Contingency | 8% of €282,600 | €22,600 |
| **Total** | | **€305,200** |

Rates are fully loaded annual costs for senior engineers working from India,
denominated in EUR so a European funder can read them. No line is a management
fee, and there is no partner-institution overhead.

**Infrastructure, €4,800.** Proof production is 200,000 attempts at 1 vCPU-minute
each: 3,333 vCPU-hours at $0.01775 — **$59**. Scans for 12,000 subject packages at
4 CPU-minutes each: 800 vCPU-hours — **$14**. Re-verification of every record once
a quarter at 400,000 attempts: **$118**. Serving at one million records: **$168 a
year** on the arithmetic in §2. Testbed image builds, artifact storage, CI minutes
and a second mirror make up the remainder, which is about €3,600 of the €4,800 and
is mostly the cost of running the full 13-scanner testbed image on every
security-affecting change — the one place where compute is not trivial, because it
is 8.7 GB of image per build.

The ratio is the argument: **compute is 0.1% of this budget, and people, review
and governance are 82% of it.** Paying for machines to prove things is cheap;
paying for humans to decide whether to believe them is the whole cost of a
trustworthy pool.

**Seed tiers**, for funders that issue smaller grants:

| Tier | Covers | Delivers |
|---|---|---|
| €25,000 | M1 | The specification, schema, validator and the governance draft, published under CC0 |
| €50,000 | M1 + M2 | Plus the reference producer and 5,000 signed records with re-runnable proofs |
| €305,200 | All six milestones | The pool as public infrastructure, an independent audit and a legal home |

---

## 8. What we are not asking for

- **Not a subsidy for Arniko's product.** The commercial scanner is not in this
  budget. Nothing funded here becomes closed, and no record is paywalled.
- **Not a grant to beat the pinned upstream pack.** Our recall is below it and §4 says so. If
  the goal is a better detector, this is the wrong proposal.
- **Not a research project.** There is no paper at the end. The deliverables are a
  schema, a signed corpus, a query surface and an audit.
- **Not a maintenance grant.** We are not asking anyone to keep an existing
  scanner alive; we are asking for the evidence layer it and its competitors
  publish into.
- **Not exclusivity, equity or IP.** Records are CC0, code is Apache-2.0, and the
  governance seat a funder gets is a seat, not a veto over findings.
- **Not a permanent dependency.** M3's static mirror exists so the pool survives
  its operators; M6 exists so it survives its funder.
