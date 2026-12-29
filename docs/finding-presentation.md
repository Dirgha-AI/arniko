# Finding presentation

`src/triage/findingPresentation.ts` groups and orders existing contract findings
for display. `presentFindings` does not scan, merge, score, or change findings.
Every returned finding is the original object, with its state and evidence
intact, and the caller's array is not modified. Display order is not a priority,
history, or confidence measurement.

The package root exports `presentFindings` and all five public types:
`FindingGroupKey`, `FindingGroupSort`, `FindingPresentationOptions`,
`FindingGroup`, and `FindingPresentation`.

## Grouping and sorting

With no options, `presentFindings(findings)` returns
`{ groupBy: 'rule', groups }`. Group keys use exact `rule` equality: a near-miss
prefix is a different rule, and `null` is a valid group distinct from the string
`"null"`.

Each `FindingGroup` has four fields:

| Field | Meaning |
|---|---|
| `rule` | The exact shared rule id, or null. |
| `severity` | The highest contract severity carried by a group member. |
| `count` | The number of original finding objects in the group. |
| `findings` | Those objects, ordered as described below. |

For example:

| Input finding | Rule | Severity | Output row |
|---|---|---|---|
| `fnd_01` | `security.sql` | high | 2 |
| `fnd_02` | `security.sql` | low | 2 |
| `fnd_03` | `security.sql.extra` | critical | 1 |
| `fnd_04` | null | medium | 3 |

The prefix near miss does not join the `security.sql` row. Its own row sorts
first because its highest severity is critical.

The options and order are:

| Option | Values | Behavior |
|---|---|---|
| `groupBy` | `rule` (default), `none` | Select rule rows or one flat finding list. |
| `sortBy` | `severity` (default), `count` | Order groups by highest severity or member count, both descending. |

Severity uses `canonicalSeverityRank`; the five contract severities are critical,
high, medium, low, and info. Within a group, findings sort by descending severity
and then ascending stable finding `id`.

Groups with equal primary order sort by highest severity when count ordering is
active, then by exact rule. Null sorts before string rule ids, and strings use a
deterministic code-unit comparison. These rules make output independent of input
order for valid contract findings.

With `{ groupBy: 'none' }`, the result is
`{ groupBy: 'none', findings }`, sorted by descending severity and then id.
`{ groupBy: 'none', sortBy: 'count' }` throws `TypeError`: there are no groups
whose counts could be ordered.

## Invalid records

TypeScript requires `id`, `rule`, `severity`, and `state` on a contract finding,
but JavaScript callers and parsed data can still violate that contract at
runtime.

Presentation throws `TypeError` for a non-array input, unsupported
option value, null finding, absent or null id, severity or state, an empty id, or
a missing rule. A null rule remains valid.

A missing or non-contract severity is
not silently substituted: in particular, `unknown` belongs to triage's separate
canonical assessment scale, not `ContractFinding.severity`. The contract state
`unknown` remains valid and keeps its existing evidence. These checks are not
whole-schema or evidence validation; other fields are retained unchanged.

An empty input returns an empty `groups` array in grouped form, or an empty
`findings` array in flat form. That only describes the input list; it does not
say that any scanner completed or that an analysed subset had no findings.

`tests/triage/findingPresentation.test.ts` covers exact and null grouping,
prefix near misses, both group orders, deterministic ties, duplicate ids,
malformed records, package-root runtime and type exports, and ungrouped-count
refusal. It also checks input, object, unknown-state and evidence preservation.
ADR 0055 records why presentation stays local to these operations.
