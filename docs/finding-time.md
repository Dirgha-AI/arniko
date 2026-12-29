# Local finding-time filters

`src/triage/findingTime.ts` selects existing findings by one explicit local
observation or deliberation action. It does not alter a scan, modify finding
state, contact a service or create historical observations.

## Inputs

Each entry contains an existing `ContractFinding`, an `observedAt` timestamp and
an optional local deliberation carrying its own `decidedAt`. The caller must
supply these observations from its retained records. The original findings
contract has no finding-history clock; a current scan timestamp must not be
invented as an earlier first observation.

```ts
const selection = filterFindingTime(entries, {
  action: 'opened',
  window: 'last_7_days',
  now: new Date('2026-12-29T12:00:00.000Z'),
});
// Apply other local facets only to selection.qualified.
```

The four windows mean the preceding 24 hours, 7 times 24 hours, 30 times 24
hours, or all recorded time. The lower boundary is included. A future timestamp
is not silently accepted as recent. `now` is explicit; the module does not read
a wall clock. The helper is synchronous and deterministic.

## Qualified and excluded records

`qualified` retains each input entry and finding by reference. `excluded`
contains its entry and one reason:

- `observed_at_invalid`, `observed_at_future` or `observed_outside_window`;
- `triaged_at_missing`, `triaged_at_invalid`, `triaged_at_future` or
  `triaged_outside_window`.

Even `all_time` rejects a missing or malformed selected timestamp. A finding
without a deliberation timestamp has not necessarily been reviewed elsewhere.
An excluded timestamp is not an unknown analysis state or a missing finding.
Time filtering runs before any other local facet is applied to `qualified`.
The caller retains the original document and its scanner statuses and coverage.
An empty selection is not a statement that the analysed subset had no findings.

Unsupported actions or windows and an invalid `now` throw `TypeError` rather
than choosing a default. No connected history, remote triage or deployment is
implemented or implied by this helper. See ADR 0048 for the boundary.

`tests/triage/findingTime.test.ts` demonstrates the missing behavior failing
before the implementation and the exact window, error and identity invariants
after it.
