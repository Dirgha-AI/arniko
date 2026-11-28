# 0014. Reachability applies to code-path findings; presence without a location is its own support

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/graph/`, `src/judge/`, `src/contract/`, `src/cli.ts`, `docs/contract.md`
- **Decision owner:** Department 2 — Detection

## Context

A finding that carries no file and line has no place in the code to ask about.
Examples are a package advisory from `grype` or `trivy`, an IaC misconfiguration
from `checkov`, and a secret from `betterleaks`. The graph answered that question
with `inconclusive` (`src/graph/provider.ts:220`), and J0 turned `inconclusive`
into `unknown` (`src/judge/j0.ts:49`). The contract reserved `unknown` for a
finding that "could not be analysed".

We measured the effect on this repository's own corpus on 24 November 2026
(`docs/benchmark-report.md`). Five of eight scanners reported a 100% `unknown`
rate. They were finding exactly what they were built to find. That was 145
`unknown` findings from trivy and 121 from grype.

Every one of them was a real dependency result. A product that reports `unknown`
a third of the time teaches its reader to ignore the column. Ignoring it costs
the same as never reporting it.

The state was also unsupported. `unknown` requires a reason a reader can act on.
The reason here was "there is nothing to locate".

That is a fact about the finding. It is not a fact about an analysis that came up
empty.

## Decision

A finding with no file and line gets **`present`**. The reason is carried in `ref`
and `stateSupport.kind = presence_without_location`. The vulnerable thing is
present where the scanner found it. No code-path claim is made or implied.

A probe that says there is no place to ask about gets its own status,
`not_located` (`src/judge/types.ts`). It is not `inconclusive`.

The two states are kept apart everywhere a reader could confuse them:

- **the coverage object** carries `coverage.notLocated`, the number of findings
  the analysis was never asked about, separate from `coverage.analysis`'s
  `notAnalysed` files, which means the analysis ran and skipped something;
- **the CLI's graph line** prints how many findings carry no code location and
  says reachability does not apply to them, beside the count it analysed;
- **`docs/contract.md`** states the rule: the reachability states describe
  code-path findings. A finding with no code location carries presence without
  reachability, in its own field rather than inferred from silence.

Two properties are non-negotiable and the tests hold them. A package finding is
never `reachable`, because nothing proved a route. It is never `unreachable`,
because the analysis never ran on it. `present` is the only state that is true for
both.

## Consequences

- Allowed: `present` with either support kind. A surface can branch on the kind.
  That tells a package advisory from a scanner hit whose reachability was
  undetermined.
- Forbidden: returning `unknown` for a finding the graph was never able to ask
  about. Such findings also stay out of the analysed denominator of the graph
  line.
- Costs: `CitationKind` gains a value and `Coverage` gains a required field. Both
  are additive inside `arniko.findings/2`. A consumer that treats `present` as
  "scanner output only" now sees a second kind. It should read the `ref`.
- Costs, measured: the corpus page's per-state table and `unknown` column change
  (`docs/benchmark-report.md`). Eight scanners' results are now described
  accurately instead of pessimistically. The suite pages are unaffected: their
  findings carry locations.

## What would reverse this

A finding type whose vulnerability genuinely lives in the code but whose location
cannot be recorded. At that point the honest answer is `unknown` with a reason.
The `not_located` status should not be used for it.
