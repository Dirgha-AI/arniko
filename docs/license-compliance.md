# Licence compliance

`arniko licenses` reads every component's declared licence, normalizes it to
SPDX, and judges it against a policy. It answers two questions a legal review
asks. What obligations does this tree carry? Which of them has somebody
decided to accept?

```bash
arniko licenses                              # the report for this tree
arniko licenses --policy licence-policy.json # the gate, with its exit code
arniko licenses --sbom bom.cdx.json --format md --output LICENCES.md
```

## Where the data comes from

A live tree is read by the same inventory `arniko sbom` writes. `--sbom` reads a
CycloneDX or SPDX JSON document instead, so a pipeline can judge the exact SBOM
it archived. A source that cannot be read is an error (exit 2), never an empty
report: an empty report would say the tree has no obligations.

The component's licence strings are the manifest's, verbatim. The npm resolver
reads each installed `package.json`; the other resolvers read the lockfile
fields. A package whose licence the tree does not state is `unknown`, not
permissive.

## Normalization

Every id is mapped to its canonical SPDX id. Case and the common aliases are
folded: `mit` and `MIT License` are `MIT`, `Apache 2.0` is `Apache-2.0`. A
deprecated id is replaced by the one SPDX names: `GPL-2.0+` is
`GPL-2.0-or-later`. The original expression is kept beside the normalized one
in every row.

Expressions follow the SPDX 2.3 grammar: `AND`, `OR`, `WITH`, parentheses, and
the deprecated `+` operator. `AND` binds tighter than `OR`. An expression that
does not parse is rejected with the offset of the problem, and its component is
reported as `malformed`. Nothing is guessed from a broken string.

## Classes

| Class | What it means |
| --- | --- |
| `permissive` | MIT, Apache-2.0, BSD, ISC and their peers. Keep the notice. |
| `weak-copyleft` | LGPL, MPL, EPL and their peers. Usable behind a documented boundary. |
| `copyleft` | GPL, AGPL, SSPL, EUPL, OSL and their peers. The distributed work inherits it. |
| `unknown` | No licence stated, or an id this reader does not know. Obligations are unread. |
| `malformed` | The declared expression does not parse. No permission can be read. |

The class is the best alternative of the expression. `OR` is a choice, so
`MIT OR GPL-3.0-only` is permissive and both alternatives are still shown.
`AND` applies every term, so `MIT AND GPL-3.0-only` is copyleft.

## Dev and runtime

A component whose SBOM scope is `excluded` is dev-only: the test, build or
provided set that does not ship. It is always reported, with its class. It is
judged only when the policy includes dev components, and a denial there fails
the gate only with `failOnDev`.

An SPDX document carries no scope, so every component read from one is judged as
runtime. The report says so in its warnings.

## Policy

A licence policy is JSON. It can be a file of its own with the schema
`arniko.license-policy/1`, or a `licenses` section of an `arniko.policy/1`
document. Both shapes carry the same vocabulary and are read by the same
parser, so they cannot mean different things.

A standalone file is the shorter form for a pipeline that only gates licences:

```json
{
  "schema": "arniko.license-policy/1",
  "allow": ["GPL-2.0-only"],
  "deny": ["AGPL-3.0-only", "SSPL-1.0"],
  "review": ["MPL-2.0"],
  "boundaryExceptions": [
    {
      "license": "LGPL-3.0-or-later",
      "scope": "runtime",
      "reason": "Unmodified, dynamically linked; the licence and a source offer ship beside it.",
      "approvedBy": "Legal review 2026-01",
      "expires": "2027-01-31"
    }
  ],
  "includeDev": true,
  "failOnDev": false,
  "failOnReview": false
}
```

The same policy inside a findings policy is one more section:

```json
{
  "schema": "arniko.policy/1",
  "maxSeverity": "high",
  "licenses": { "deny": ["AGPL-3.0-only"], "failOnReview": true }
}
```

`arniko licenses --policy policy.json` reads the section. A unified policy with
no section still validates, and the built-in licence policy applies.

The lists are overrides over each family's default. Permissive ids are allowed,
weak copyleft is reviewed, strong copyleft is denied at runtime, and unknown ids
are reviewed. A `deny` entry wins over every other list. An `allow` entry can
permit a copyleft id when somebody has decided to.

A boundary exception is how weak copyleft is allowed. It names the licence, the
scope it covers (`runtime`, `dev` or `any`, default runtime), and a written
reason. `approvedBy` and `expires` are recorded, and an expired exception stops
applying with a warning. A boundary exception for a strong-copyleft id is
refused when the policy is read: that is a decision, not a boundary.

## Exit codes

The gate uses the same three codes as the `arniko.policy/1` engine. It also
names the outcome `pass`, `warn`, `fail` or `error`, so a review is visible in
the decision even when it does not fail the build.

| Code | Outcome | When |
| --- | --- | --- |
| 0 | pass | every judged component was allowed |
| 0 | warn | a component is in review, or a denial does not gate (`failOnDev` is off) |
| 1 | fail | a component was denied, or was in review and `failOnReview` is set |
| 2 | error | the policy, the SBOM or a required input could not be read |

Code 2 is fail-closed. A policy that cannot be read is never a pass. A violation
outranks it, so a denied component is reported with exit 1 even when another
source was unreadable.

## Formats

`--format table` prints the summary and the components that are not permissive.
`--all` adds the permissive rows. `--format md` prints the full report, every
row with both expressions. `--format json` prints the report and the policy
decision together, for a pipeline.

## Limits

- This is not legal advice. A class is a reading of licence text, and a policy
  outcome is a decision recorded against it.
- A lockfile often states no licence. Those components are `unknown` until a
  human identifies the terms.
- An SPDX SBOM has no dev/runtime split, so everything read from one is judged
  as runtime.
- A boundary exception records a person's decision. It does not verify the
  linking or the source offer.
