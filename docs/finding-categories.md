# Finding category filtering

`@dirgha/arniko` exports a pure, offline category filter over existing
`ContractFinding` objects. Category metadata is caller-supplied in a separate
map keyed by finding object identity, not by a finding id. The filter does not
read or change the contract's free-form `category` field. It never infers a
category from severity, state, CWE, `rule`, `ruleSource`, `ruleSources`, analysis
findings, `judgement`, confidence, evidence, failures or result counts.

## Supported metadata

| Category | Meaning supplied by the caller |
|---|---|
| `security` | The caller explicitly categorized the finding as security. |
| `correctness` | The caller explicitly categorized the finding as correctness. |
| `maintainability` | The caller explicitly categorized the finding as maintainability. |

These names are exact and case-sensitive. An unsupported selected name throws
`TypeError` before metadata access; whitespace and letter case are not normalized.
Unsupported runtime metadata produces an exclusion instead of an exception, so
one invalid value does not hide later valid matches. Assigning categories and
recording their provenance belongs to the caller: this module does not invent a
taxonomy or an inference rule.

## Selection and explanations

Multiple selected categories are combined with OR. AND across category and other
facets applies only when the caller explicitly composes independent filters; the
category filter does not infer such a combination. Duplicate selections have no
additional effect. An empty selection matches no entries rather than selecting
an unfiltered view. Matches retain input order, object identity and all nested
evidence and failure references. The input arrays and findings are not changed.

Every excluded entry is returned beside the matches with its original finding
reference and one of these reasons:

| Reason | Category in the explanation | Meaning |
|---|---|---|
| `missing_metadata` | `null` | The identity-keyed map has no entry. This does not assign a category. |
| `unsupported_metadata` | `null` | A map entry exists but its value is not exactly one supported category. Present `undefined` belongs here, not in `missing_metadata`. |
| `not_selected` | The explicit category | Supported metadata exists, but its category is not in the selection. |

Every input appears exactly once in either `findings` or `excluded`. An exclusion
is a metadata-filter outcome, never a finding state or an absence claim.

```ts
import {
  filterFindingsByCategory,
  type ContractFinding,
  type FindingCategory,
} from '@dirgha/arniko';

declare const findings: ContractFinding[];
declare const first: ContractFinding;
const metadata = new Map<ContractFinding, FindingCategory>([[first, 'security']]);

const result = filterFindingsByCategory(findings, metadata, ['security']);
// result.findings contains the original matching objects.
// result.excluded explains every other input entry.
```

A caller presenting the result must describe the selected, categorized subset.
An empty result says nothing about uncategorized findings or findings outside
the input subset.

ADR 0051 records the decision. `tests/triage/categoryFilter.test.ts` covers
selection, metadata handling, identity and preservation.
`tests/triage/categoryFilter.exports.test.ts` covers the package-root runtime
and type consumer surface.
