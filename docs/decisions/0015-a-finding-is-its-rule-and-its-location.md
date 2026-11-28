# 0015. A finding is identified by its rule and its location, not by the pack that reported it

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/scanners/opengrep.ts`, `src/scanners/ruleSources.ts`, `src/types/index.ts`, `src/orchestrator.ts`, `src/contract/`, `schema/findings-2.schema.json`, `docs/rules.md`, `docs/contract.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

The opengrep adapter runs one invocation per rule source. The engine does not
record which `--config` produced a result. A finding has to carry the source it
came from (`src/scanners/opengrep.ts:18-24`).

One of our own packs then grew a rule that the shared pack already has. The rule
`arniko.path-traversal.python` is in `rules/first-party/python.yml:115` and in
`rules/python-web/python-web.yml:102`. Both packs are what a default install runs
(`src/scanners/ruleSources.ts`, `DEFAULT_RULE_SOURCES`).

Measured on `b8b2183` with opengrep 2.0.0 and a Flask handler whose `name`
parameter reaches `open()`, the adapter returned **two findings for one match**:

| pack | `id` (the scanner's fingerprint) | column | severity | CWE | `ruleSource.id` |
|---|---|---|---|---|---|
| `arniko-core` | `7e49a977…8ca98b3c_0` | 10 | medium | `CWE-22` | `arniko-core` |
| `arniko-python-web` | `e935005d…ff1ca8ff_cea465_0` | 15 | high | `CWE-22: Improper Limitation…`, `CWE-73: External Control…` | `arniko-python-web` |

The columns differ because the Python web rule carries `focus-metavariable: $PATH`
and the shared rule does not. The second pack therefore reports the range the
metavariable covers. That is the reason the identity cannot include the column.
The column is not the same on two claims of one match.

The consequences were all downstream of that one list. Every output format counted
two. The risk score weighted the finding twice, and the gate counted two where the
scanner reported one.

The possibility was known when the second rule was written. Its own
`arniko.limitation` metadata says "Where both rules' sources and sinks meet, the
default install reports the same traversal twice". Nothing turned that sentence
into behaviour.

The shipped duplicate is gone from `main` by a second route. `e15ac48` removed
`arniko.path-traversal.python` from `rules/python-web` and added
`tests/scanners/rule-ids-unique.test.ts`. The new test holds every pack the
product ships to a globally unique rule id. That closes the case for our own packs
and leaves three open.

The three are a registry set we do not control and two operator directories the
operator pointed at. The third is one pack that declares a rule id at two paths.
It is not hypothetical.

The pinned `semgrep-rules` ships `raw-html-format` twice. It accounted for 109 of
the 119 duplicate rows in the committed `descriptor-with-first-party-python`
result. Removing our own overlap fixed one instance of the class; the identity
fixes the class.

## Decision

A result's identity is **the rule that fired and where it fired**: the stable
`ruleId`, the file and the line. The rule source is not part of it. Two results
claim the same finding when they agree on those three and their CWE lists share
an identifier. When they do, the adapter keeps one finding and records every
claimant in `ruleSources` sorted by id.

It keeps the canonical claimant's fields, and takes the strongest severity any
claimant gave.

The CWE is compared as a list rather than as one value. Packs do not agree on how
many weaknesses to name. The shared pack lists `CWE-22` for path traversal, and
the Python web pack lists `CWE-22` and `CWE-73` for the same rule.

One identifier in common is agreement. Two results that name disjoint weaknesses
(a `CWE-89` result against a `CWE-22` one) stay apart. That is the guard the
non-negotiable asks for.

A pack that reports two matches for one identity while another reports one is left
unmerged. The report does not say which of the two the single match is.

Pairing them by arrival order therefore attaches one match's provenance to the
other and loses a finding. The pack that reports two is usually the one whose
source list is wider. The finding lost is the one it exists to catch.

The scanner's own fingerprint is not part of the identity either. It is the part
that is easy to get wrong. Opengrep derives it from the rule as written, including
the config path it arrived through. One match under two packs therefore has two
fingerprints.

Inside one pack the fingerprint is not consulted either. A pack that reported more
than one match for a line has several matches. Their number is the evidence. The
adapter keeps every one of them and merges none, which needs no fingerprint.

The first version of this change paired claims by fingerprint and by arrival
order. An independent review showed it attaching one match's provenance to another
match on the same line. It lost a finding that way. Counting is what replaced it.

`ruleSource` keeps its shape and its meaning, and gains a sibling:
`ruleSources: RuleProvenance[]` on the finding and in the contract document. The
field is additive and optional in the schema. A document written before it existed
still validates. A consumer that reads only `ruleSource` still gets an answer.

## Consequences

- **Allowed:** a rule id may appear in more than one pack. When each pack
  reports one match for the line, the duplicate is reported once with both
  licences on the record. When they disagree about how many matches there are,
  the line is over-reported instead. The same match can appear twice, once per
  pack, and `duplicatesMerged` is absent because nothing was merged.
- **Forbidden:** merging across files, across lines, across disjoint CWEs, or
  between a pack's single match and either of another pack's two.
  `tests/scanners/rule-claim-identity.test.ts` holds each of those apart.
- **Allowed, and deliberate:** reporting more findings than there are matches
  when the packs disagree about how many they saw. Over-reporting an ambiguous
  line costs a reader one row; under-reporting costs them a defect.
- **What it costs:** a merged finding carries the canonical pack's prose and the
  strongest claimant's severity, so the two can come from different packs. The
  page a reader sees is the more serious claim with the canonical wording.
- **Where the cost lands:** `src/scanners/` pays it. Nothing downstream changed
  shape. The adapter's list is the scan's list, so coverage, the score, the gate
  and every format read one finding because there is one finding.
- **What it does not replace:** keeping our shipped packs free of duplicate ids,
  which `tests/scanners/rule-ids-unique.test.ts` enforces. Two packs sharing an
  id is still a configuration defect even though it no longer inflates a count.

## What would reverse this

If a pack ever claims a rule id for a *different weakness* — same id, disjoint
CWE — the id has stopped being an identity. The CWE comparison is what stops the
merge today. A pack whose weakness overlapped a stranger's by one identifier
would get past that guard. This record would then need the class in the identity
instead.

The cluster keeps the intersection of the weaknesses its members have named, not
a record that each pair agrees. Chaining pairwise agreement would let A join B on
`CWE-22` and B join C on `CWE-73`. A and C would share nothing. The group's common
weakness would then be empty, which is a merge with no evidence behind it.

The intersection means a third pack whose weakness agrees with only one earlier
member stays out. That over-reports, and it never merges on nothing.
