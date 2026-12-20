# Policy, ignores and baselines

`arniko policy` judges one findings document against a declarative policy.
It never scans. The document is the input, so the same policy can judge a live
scan, an archived report or a pull-request comparison.

```
arniko policy check --findings report.json --policy policy.json
arniko policy baseline --findings report.json --out accepted.json --reason "legacy admin path"
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Pass: every gate was evaluated and none tripped. Also: a baseline was written. |
| 1 | A gate tripped: a finding crossed `maxSeverity`, a `failOn` rule or the new-only gate. |
| 2 | The command could not run: bad flags, or an unreadable findings, policy, baseline or ignore file, or a required snapshot that is absent or stale. |

Code 2 is fail-closed. A policy that could not be read is not satisfied. A
pipeline that treats 2 as green has removed the gate.

## The policy file

```json
{
  "schema": "arniko.policy/1",
  "maxSeverity": "high",
  "failOn": [{ "state": "reachable", "severity": "critical" }],
  "failOnNew": true,
  "baseline": "accepted.json",
  "ignore": "ignore.json",
  "requireFreshSnapshots": ["kev", "epss"],
  "snapshotMaxAgeHours": { "kev": 24 },
  "pathExceptions": [{ "path": "tests/**", "maxSeverity": "medium" }]
}
```

| Field | Meaning |
| --- | --- |
| `maxSeverity` | Any finding above this severity is a violation. The states that carry their own excluding analysis do not count. |
| `failOn` | Rules of `state` and a severity floor. No state counts every gating state, as `--fail-on` does. An optional `path` narrows a rule. |
| `failOnNew` | Any actionable finding the baseline does not cover is a violation, whatever its severity. Needs a baseline. |
| `baseline` | Baseline path, relative to the policy file. `--baseline` overrides it. |
| `ignore` | Ignore-file path, relative to the policy file. `--ignore` overrides it. |
| `requireFreshSnapshots` | Feeds that must be fresh. A missing or stale one exits 2. |
| `snapshotMaxAgeHours` | Per-feed freshness window, in hours, overriding the feed default. |
| `pathExceptions` | Per-path overrides of `maxSeverity`, `failOnNew` or an `ignore` with a reason. |
| `licenses` | The licence gate's lists and switches. Read by `arniko licenses`. |

Every field is optional. An unknown field is an error, because `maxSeverty`
silently doing nothing is how a gate stops gating.

Path exceptions are read in file order. The last matching one wins for each
field it sets. `maxSeverity: null` removes the ceiling for that path.

## Licences

A policy may carry a `licenses` section. It is the same vocabulary as the
standalone `arniko.license-policy/1` file, read by the same parser and decided
by the same evaluator.

```json
{
  "schema": "arniko.policy/1",
  "maxSeverity": "high",
  "licenses": {
    "allow": ["GPL-2.0-only"],
    "deny": ["AGPL-3.0-only"],
    "failOnReview": true,
    "includeDev": true,
    "failOnDev": false
  }
}
```

`arniko licenses --policy policy.json` reads the section and answers `pass`,
`warn`, `fail` or `error`. A `review` outcome is a warning, so it exits 0
unless `failOnReview` is set. `arniko policy check` reads the same file for
findings and says in its warnings that it did not evaluate the licence section.

A policy with no `licenses` section still validates. The built-in licence
policy applies, and the decision says so. The lists and the boundary exception
are documented in `docs/license-compliance.md`.

## The ignore file

```json
{
  "schema": "arniko.ignore/1",
  "rules": [
    {
      "id": "fixtures",
      "reason": "test fixtures hold deliberately fake credentials",
      "expires": "2027-01-31T00:00:00Z",
      "path": "tests/fixtures/**",
      "rule": "CWE-798*"
    }
  ]
}
```

`path` is a path glob. `scanner`, `rule` and `title` are wildcard patterns.
`cve` is exact and `severity` is one band. Every condition present must hold.

An ignore is not a mute switch. Each rule carries a reason, and an ignored
finding stays in the decision with the rule that excluded it.

An expired rule excludes nothing. Its finding is actionable again, and the
report names the rule and its expiry. A rule that matches nothing is reported
too.

## Baselines

`arniko policy baseline` writes the document's actionable findings as accepted
entries, with the reason on each one. `check --baseline` then calls those
findings known and the rest new.

An entry matches on scanner, rule, file and title, so a moved line stays known.
The finding id is a second identity, reported as `id` when it is what matched.
An entry with no reason, no acceptance date or a passed expiry covers nothing.
The baseline is compared against the actionable findings: one the document or
an ignore already excluded needs no acceptance.

## Snapshots

The exploit feeds are the ones `arniko feeds` maintains: CISA KEV, FIRST EPSS
and NVD. A scan reads them offline. A policy may require them to be fresh.

- A stale snapshot nobody required is a warning. It was used, and its age is in the exploitability evidence.
- A stale snapshot a policy required is an error, and the run exits 2.
- `--feeds-cache` names the snapshot directory. Without it, a policy that requires snapshots reads the install's own cache.

## Prioritization

Each finding is scored by the risk model in `docs/risk-model.md`: severity,
reachability from the finding state, exposure, exploitability from KEV and
EPSS, and asset value.

Every factor carries its value, provenance, source and evidence. An assumed
factor says so. The order is total: score, then the contract's finding order.
The same set of findings always comes back in the same order.

## Determinism

Two runs over the same inputs at the same instant produce byte-identical JSON.
`--now` fixes the instant for a reproducible run or an audit.
