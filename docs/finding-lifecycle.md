# Code lifecycle filtering

Code lifecycle is evidence about the workflow scope of a run, supplied beside a
run's contract findings. It is not a finding state, a deployment observation, or
a statement about rule or language maturity. Filtering produces a view; it does
not rewrite the findings document.

## Classification

`src/triage/codeLifecycle.ts` accepts a `CodeLifecycleRunContext` separately from
`ContractFinding` objects. Import all lifecycle APIs from `src/index.ts`, or
`@dirgha/arniko` as a consumer. Result and exclusion types default to `ContractFinding`.

| Lifecycle | Required run/ref evidence |
|---|---|
| `production` | A branch with a non-empty ref name and `primary: true`. |
| `pre_production` | A valid change request with a non-empty ref name. A primary target is allowed and does not make the run production. |
| `unknown` | Every other ref, and any missing, invalid or conflicting scope. |

There is no default primary branch name. A branch named `main` is production
only when its caller explicitly marks it primary. An explicitly non-primary
branch is `unknown`, not `pre_production`.

Tags, commits and other ref kinds are `unknown` even if they carry a primary
label.

Change-request kind takes priority even when it or its target is primary. For a
change request, an omitted or null target means no target is recorded. Other
target data must be a branch object with a non-empty ref name and boolean
`primary` value; another kind conflicts and other malformed targets are invalid.
Any branch target, including null, has `conflicting_ref_scope`.

No signal is read from the finding. In particular, a rule's maturity, language
support, finding severity, finding state, evidence kind or execution outcome
cannot supply a lifecycle. A finding whose state is `unknown` can still belong
to a production run, and a successfully analysed finding on an unknown ref still
has unknown lifecycle.

## Exact selection

`filterCodeLifecycleFindings(findings, context, selected)` accepts only
`production` and `pre_production` as selected values:

- `['production']` keeps findings only when the run is an explicit primary branch;
- `['pre_production']` keeps findings only when the run is a change request;
- both values keep findings for either known lifecycle;
- an empty selection keeps none;
- `unknown` is not selectable. A non-array or unsupported selection throws
  `TypeError` before classifying context or reading findings, not an exclusion.
  Empty findings never hide this configuration error.

The result contains `assessment`, `findings` and `excluded`. Each exclusion keeps
the original finding, lifecycle and reason. An unselected known lifecycle uses
`lifecycle_not_selected`; unknown keeps its specific classification reason:

| Reason | Scope evidence |
|---|---|
| `missing_run_context` | No run context was supplied. |
| `invalid_run_context` | The run context is not an object. |
| `missing_ref` | The run has no ref, including an explicit null ref. |
| `invalid_ref_context` | The ref is not an object or has no string kind. |
| `invalid_ref_name` | The ref name is empty, blank or not a string. |
| `invalid_primary_flag` | A supplied primary label is not boolean. |
| `missing_primary_flag` | A branch has no primary label. |
| `non_primary_branch` | A branch is explicitly not primary. |
| `unsupported_ref_kind` | The ref is a tag, commit, another kind or an unrecognised kind. |
| `invalid_change_request_target` | A supplied, non-null change-request target is malformed. |
| `conflicting_change_request_target` | A change-request target has a non-branch kind. |
| `conflicting_ref_scope` | A branch also carries a target, including explicit null. |

For example, importing through the package entry:

```ts
import { filterCodeLifecycleFindings } from '@dirgha/arniko';
const view = filterCodeLifecycleFindings(document.findings, {
  ref: {
    kind: 'change_request',
    ref: 'refs/changes/42',
    primary: true,
    target: { kind: 'branch', ref: 'main', primary: true },
  },
}, ['pre_production']);

// view.assessment = { lifecycle: 'pre_production', reason: 'change_request' }
// Every view.findings entry is also present in document.findings.
```

The explicit primary labels in this example do not make the change request a
production run.

## Preservation and reporting

Accepted and excluded entries retain the original `ContractFinding` object and
order. Nested `ruleSource`/`ruleSources`, `fixes`, judgement and evidence retain
reference identity; confidence, state, state support and source remain unchanged. The filter performs no
state transition, adds no suppression and mutates neither the finding nor its
input array. The original validated document therefore remains available for
audit and other projections.

An empty filtered view says only that no findings matched the selected lifecycle
for the supplied run context. It does not say that the scanned subset had no
findings, that a scanner succeeded, or that unknown-context findings were
analysed away. Callers retain scanner and analysis status separately and must
retain the exclusion reasons when displaying narrowing.

The classifier and filter are pure and offline. They run no scanner, network
request or service.

## Check

```bash
pnpm vitest run tests/triage/codeLifecycle.test.ts tests/triage/codeLifecycle.public.test.ts
```

The tests cover positive and near-miss refs, primary-target change requests,
missing and malformed scope, conflicting targets, empty input and fail-fast
configuration. They also cover exact selection, reasoned unknown-context exclusion,
deterministic exclusion order, inbound root exports and reference-level preservation
of finding identity, evidence, source and state.

ADR 0052 records the decision.
