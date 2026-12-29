# Finding rule and ruleset filters

`filterFindingRules` selects over an already available array of local findings.
Its runtime is exported by `src/triage/index.ts` and `src/index.ts`; the five
public type contracts are exported separately. Import them from the package's
`.` export, not an unregistered triage subpath. The implementation does not
launch a scan, change detection or policy, import a read service, fetch ruleset
metadata, or modify any finding. Each input entry and its finding, evidence,
and state-support objects keep their original identity.
[ADR-0054](decisions/0054-rule-filters-are-local.md) governs this behavior.

## Selection

```ts
import { filterFindingRules, type FindingRuleEntry } from '@dirgha/arniko';

const result = filterFindingRules(entries, {
  rules: ['scan.exposure', 'scan.validation'],
  rulesets: ['exposure-audit'],
});
```

- Each entry contains a native `ContractFinding` in `finding`. It may also carry
  an explicit `rulesets` array of supplemental names recorded by the caller.
- `rules` compares the native `finding.rule` id; it does not use the separately
  named J0 `judgement.rule` taxonomy. A null, empty, or whitespace-only rule is
  missing and cannot match, even when native ruleset provenance is present.
- `rulesets` compares a union of recorded names: the canonical
  `finding.ruleSource.id`, every native `finding.ruleSources[].id` that records
  another claimant, and explicit supplemental `entry.rulesets`.
  Optional or invalid native provenance carries no name.
- **Never infer a supplemental name from a rule-id prefix, substring, or policy
  presence.** Supplemental names are caller metadata, not native evidence.
  Unknown or insufficient provenance does not authorize a guessed group.
- Comparisons are exact and case-sensitive: `pack-one.extended` does not match
  `pack-one`, `pack-one` does not match `Pack-one`, and neither can match by a
  substring. Empty and whitespace-only ids are unusable and classified missing.
  Trimming decides missing versus present only, never transforms an id into a
  match. A padded nonempty id remains present but does not match an unpadded id.
- Within each selected facet, ids are ORed. With both facets selected, rule and
  ruleset membership is ANDed. There is no time-facet or other-facet input.
- An omitted (absent) facet is inactive. A rule-only filter does not require
  known ruleset provenance, and a ruleset-only filter does not require a rule.

Malformed or `null` supplemental arrays, invalid members, and non-string native
provenance cannot contribute a name. Whitespace-only values are missing too;
valid nonmatching recorded ids remain mismatches. Policy content and scan plans
never become names.

The result retains source order:

```ts
{
  qualified: FindingRuleEntry[], // All active facets match.
  excluded: Array<{
    entry: FindingRuleEntry,    // The identical input entry.
    reasons: string[],
    explanation: string,
  }>,
}
```

`reasons` contains one reason for each failed active facet:

| Reason | What missing or differing value means |
|---|---|
| `rule_missing` | No nonempty, non-whitespace native `finding.rule` was recorded. |
| `rule_mismatch` | A native rule exists but no exact rule id matched. |
| `ruleset_missing` | No usable, nonempty native provenance or explicit supplemental name was recorded. |
| `ruleset_mismatch` | At least one name was recorded, but no exact selected name matched. |

The plain `explanation` says why each row is absent from `qualified`. An empty
`qualified` array means that supplied findings did not support the named
selections; every `excluded` row says why. A report must name the original
scan's analysed subset. No match in this local selection says nothing about
absence in the repository, unselected findings, or other scans. This behavior
makes no change to the finding state, evidence, or analysis coverage.

## Invalid and empty options

Selection is distinguishable from omission: `undefined` (or an absent key)
is the only way to make a facet inactive. The helper throws `TypeError` when a
selected facet is `null`, not an array, or an empty array. It also rejects
non-string, empty, or whitespace-surrounded entries. Indexed `for...of`
iteration validates every entry, including holes in sparse arrays, for both
facets before reading any finding. Do not use `[]` to mean all or nothing, and
do not coerce a single string into an array.

Omitting both facets is an explicit identity selection over a newly allocated
result array. These checks apply even when there are no findings.

Supplemental names stay local recorded input. They never become native
provenance or change the evidence of a finding.

## Test

```sh
NODE_OPTIONS=--disable-warning=ExperimentalWarning \
  ./node_modules/.bin/vitest run \
  tests/triage/ruleFilter.test.ts tests/triage/ruleFilter.public.test.ts
./node_modules/.bin/tsc --noEmit
./node_modules/.bin/tsc -p tsconfig.tests.json
./node_modules/.bin/vitest run tests/triage/
```

The tests use complete `ContractFinding`-shaped objects with `present` state and
`scanner_output` support, including nullable rules; they are demonstration
fixtures, not new product evidence. The tests include null, empty and
whitespace-only rules, malformed native and supplemental values, sparse
selections, and a `vi.fn` scan that is never called. The public test imports
the runtime and all five types through `src/index.ts`.
