# Policy rules

A policy rules file reclassifies or excludes findings after the scanners have run.
It exists for the judgements Arniko cannot make for you. A rule can decide that a
finding in `tests/fixtures` is deliberate. Another can decide that an injection
finding in this repository is worth more than the scanner's default.

Rules cannot add findings. A scan with nothing to report stays clean whatever
the rules say, which is why the engine is described as post-scan handling
rather than detection.

## Where Arniko reads it

- `ARNIKO_POLICY_RULES=/path/to/rules.json` in the environment, for the CLI and
  the server.
- `policy.rulesFile` in the `ArnikoConfig` object passed to
  `ArnikoOrchestrator`, for embedding.

The file is read once per scan, at the end of the run, after every scanner has
reported. If it is missing or does not validate, the scan is marked `failed` with the
reason, and the findings are still returned. A rule you wrote and silently lost is
worse than a scan that says it could not apply it.

## Format

```json
{
  "version": 1,
  "rules": [
    {
      "id": "fixtures-are-not-secrets",
      "description": "Test fixtures hold deliberately fake credentials",
      "action": "suppress",
      "match": [
        { "field": "file", "operator": "contains", "value": "tests/fixtures" }
      ]
    },
    {
      "id": "injection-is-critical-here",
      "description": "Anything injection-shaped is a release blocker here",
      "action": "escalate",
      "severity": "critical",
      "match": [
        { "field": "tool", "operator": "equals", "value": "opengrep" },
        { "field": "title", "operator": "matches", "value": "\\binjection\\b" }
      ]
    }
  ]
}
```

`version` must be `1`. `rules` must be an array. Each rule needs `id`, `action`
and a non-empty `match`.

### Fields

| Field | Value it is matched against |
| --- | --- |
| `tool` | Scanner name, e.g. `opengrep`, `betterleaks`, `trivy` |
| `title` | Finding title |
| `description` | Finding description |
| `message` | `title: description` |
| `file` | File path the finding points at |
| `rule` | Scanner rule id or CWE, when the scanner reported one |
| `severity` | Normalised severity: `critical`, `high`, `medium`, `low`, `info` |

### Operators

| Operator | Meaning |
| --- | --- |
| `contains` | Substring, case-sensitive |
| `not_contains` | Inverse of `contains` |
| `matches` | JavaScript regular expression, case-sensitive. Invalid patterns are rejected when the file loads |
| `equals` | Case-insensitive string equality |
| `starts_with` / `ends_with` | Prefix / suffix, case-sensitive |
| `gt` / `lt` | Numeric comparison against a number value |

A condition whose field is absent on a finding does not match, so a rule that
asks for `rule` never fires on a finding without one.

### Actions

| Action | Effect |
| --- | --- |
| `suppress` | Marks the matched findings `not_applicable`, excluded by this rule. They stay in `findings` with the rule id as their `stateSupport.ref` |
| `escalate` | Raises the matched findings to `severity`. It never lowers a severity, and `severity` is required |

### Order

Rules apply in file order, and each one sees the output of the previous. A
`suppress` later in the file cannot resurrect a finding an earlier rule excluded. An
`escalate` earlier in the file can be read as a condition by a later `severity`
rule.

## What it does not do

- It does not score findings differently. Ordering and the scan risk score are
  computed after the rules have run, from the severities the rules left behind.
- It does not read YAML. An earlier revision of this engine shipped a hand-written YAML subset parser. JSON
with a validating schema replaced it
  because a rule format that silently mangles a pattern is worse than no rule
  format.
