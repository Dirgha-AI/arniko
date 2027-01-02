# Mechanical adjudication

Short version: a rule decides what a rule can decide, and the rest is marked
`NOT_POWERED` and routed. Nothing is dropped, and nothing undecided is called
a finding.

The tool lives at `tools/r11-adjudicator/`. It came out of R11 Phase 1, where a
model panel could not be sourced for the closed frame. The deterministic half
did not depend on the panel, so it was measured on its own and folded in here.

## What it decides

One finding packet carries a claim, a locator and a pinned source blob. The
adjudicator asks whether a literal predicate over that source settles the
claim, using the rules the product ships:

- **Secrets.** The rule regex from `rules/secrets/arniko-secrets.yml`, applied
  to the cited line and then to the +/-14 line window.
- **SCA.** The OSV events in the advisories database, evaluated against the
  version the pinned manifest declares.
- **IaC.** Literal checks: Dockerfile last `USER` and `HEALTHCHECK`, and six
  Kubernetes predicates.
- **GitHub Actions pinning.** A 40-hex ref is a commit pin; a tag or branch is
  mutable.

The class registry is the frozen 221-class one. Of those classes, 192 are
mechanically adjudicable in principle (177 secrets, 7 SCA, 8 IaC) and 29 are
not, all C-family SAST.

## The three outcomes

| Outcome | Meaning |
|---|---|
| `T` | The required condition is violated at the cited source. |
| `F` | The required condition holds at the cited source. |
| `UNDECIDABLE` | No literal predicate settles it. The row is `NOT_POWERED`. |

Only `T` and `F` are decisions. A `T` means **rule-matched in the cited
source**. It never means a confirmed live credential, and the tool never emits
that phrase.

A secrets `T` first passes the credential pre-filter, which demotes published
sample values, placeholders, bare code identifiers, low-entropy material and
test-path context. Matched values appear only as a `sha256` digest.

## NOT_POWERED, and where it goes

An undecidable case keeps its row with `status: NOT_POWERED` and a route:

- `prove` - the pinned source was fetched and the claim is about code, so the
  proof harness can settle it by execution.
- `human_triage` - there is no usable source, or the claim is agentic
  telemetry with no code context.

`--prove PATH` writes the prove queue, and the triage queue is written beside
the decisions. The summary counts both, so a reader can see what was decided
and what was only routed.

## Measured coverage

Measured on the 400 W2 fixture packets on 2 January 2027, after hardening.
The fixture set is all scanner findings, so it measures decidability, not
precision.

| Family | n | T | F | NOT_POWERED |
|---|---:|---:|---:|---:|
| secrets | 30 | 20 | 2 | 8 |
| SCA | 199 | 195 | 0 | 4 |
| IaC | 37 | 36 | 0 | 1 |
| github-actions-pinning and other unregistered | 66 | 32 | 0 | 34 |
| C-family SAST | 68 | 0 | 0 | 68 |
| **Total** | **400** | **283** | **2** | **115** |

The mechanical tier decided 71.25% of the fixture mix at zero model cost.
The other 28.75% is `NOT_POWERED`: 74 routed to prove and 41 to human triage.
Measured coverage is below the class-level 86.9% because the fixture mix is
SAST-heavy and carries 33 out-of-registry telemetry claims.

### Per class

Only classes with at least one fixture case are listed. The full 221-class
table is emitted by the tool in `r11-coverage-table.json`.

| Class | Family | n | T | F | NOT_POWERED | Status |
|---|---|---:|---:|---:|---:|---|
| `secrets.adyen` | secrets | 5 | 4 | 0 | 1 | POWERED |
| `secrets.age` | secrets | 1 | 1 | 0 | 0 | POWERED |
| `secrets.anthropic` | secrets | 1 | 1 | 0 | 0 | POWERED |
| `secrets.azure` | secrets | 1 | 0 | 1 | 0 | POWERED |
| `secrets.database` | secrets | 1 | 1 | 0 | 0 | POWERED |
| `secrets.gcp` | secrets | 4 | 4 | 0 | 0 | POWERED |
| `secrets.generic` | secrets | 2 | 1 | 1 | 0 | POWERED |
| `secrets.github` | secrets | 6 | 1 | 0 | 5 | POWERED |
| `secrets.jwt` | secrets | 1 | 1 | 0 | 0 | POWERED |
| `secrets.openai` | secrets | 1 | 1 | 0 | 0 | POWERED |
| `secrets.private` | secrets | 6 | 5 | 0 | 1 | POWERED |
| `secrets.stripe` | secrets | 1 | 0 | 0 | 1 | NOT_POWERED |
| `sca.crates` | SCA | 10 | 10 | 0 | 0 | POWERED |
| `sca.go` | SCA | 7 | 7 | 0 | 0 | POWERED |
| `sca.maven` | SCA | 2 | 0 | 0 | 2 | NOT_POWERED |
| `sca.npm` | SCA | 137 | 137 | 0 | 0 | POWERED |
| `sca.pypi` | SCA | 43 | 41 | 0 | 2 | POWERED |
| `iac.general_security` | IaC | 34 | 34 | 0 | 0 | POWERED |
| `iac.iam` | IaC | 1 | 1 | 0 | 0 | POWERED |
| `iac.networking` | IaC | 1 | 1 | 0 | 0 | POWERED |
| `iac.secrets` | IaC | 1 | 0 | 0 | 1 | NOT_POWERED |
| `sast.buffer-overflow` | C-family SAST | 2 | 0 | 0 | 2 | NOT_POWERED |
| `sast.command-injection` | C-family SAST | 4 | 0 | 0 | 4 | NOT_POWERED |
| `sast.deserialization` | C-family SAST | 18 | 0 | 0 | 18 | NOT_POWERED |
| `sast.formatted-sql-query` | C-family SAST | 7 | 0 | 0 | 7 | NOT_POWERED |
| `sast.hardcoded-credentials` | C-family SAST | 13 | 0 | 0 | 13 | NOT_POWERED |
| `sast.logger-credential-leak` | C-family SAST | 1 | 0 | 0 | 1 | NOT_POWERED |
| `sast.missing-sri` | C-family SAST | 2 | 0 | 0 | 2 | NOT_POWERED |
| `sast.path-traversal` | C-family SAST | 3 | 0 | 0 | 3 | NOT_POWERED |
| `sast.sqlalchemy-raw-sql` | C-family SAST | 5 | 0 | 0 | 5 | NOT_POWERED |
| `sast.weak-crypto` | C-family SAST | 5 | 0 | 0 | 5 | NOT_POWERED |
| `sast.weak-randomness` | C-family SAST | 6 | 0 | 0 | 6 | NOT_POWERED |
| `sast.xpath-injection` | C-family SAST | 1 | 0 | 0 | 1 | NOT_POWERED |
| `sast.xss` | C-family SAST | 1 | 0 | 0 | 1 | NOT_POWERED |
| `UNREGISTERED:agentic-telemetry` | unregistered | 33 | 0 | 0 | 33 | NOT_POWERED |
| `UNREGISTERED:arniko.template-injection.go` | unregistered | 1 | 0 | 0 | 1 | NOT_POWERED |
| `UNREGISTERED:github-actions-pinning` | unregistered | 32 | 32 | 0 | 0 | POWERED |

## The hand audit

Thirty decisions were audited by hand. None had a rule-application error, and
24 of 30 agreed with the auditor. All six disagreements were literal-predicate
correct but claim-false: three synthetic test tokens, one mock key, one
published emulator sample and one identifier mistaken for a credential. The
pre-filter now demotes all six.

## Running it

```bash
python3 tools/r11-adjudicator/r11_mechanical_adjudicator.py --out r11-out
python3 -m unittest discover -s tools/r11-adjudicator/tests -t tools/r11-adjudicator
```

The frozen frame, packets and registry are R11 artefacts and are not in this
repository. `tools/r11-adjudicator/README.md` lists every flag and the
`R11_ROOT` layout.

## What would change the numbers

A new fixture mix, a changed secrets pack, a new advisory snapshot or a
widened IaC predicate set. Each run writes its own table, so a figure is
always read from the run that produced it. The 400 W2 fixture set is closed
and is not re-opened.

## What it does not claim

- It does not say a credential is live. It says a rule matched.
- It does not decide SAST claims, and it does not pretend a model did.
- It does not treat `NOT_POWERED` as clean. An undecided case is open work.
