# 0027. Upstream rule sets stay opt-in, and the Python gap is closed with rules we own

- **Status:** Accepted
- **Date:** 2026-11-27
- **Governs:** `benchmark/suites/`, `rules/`, `docs/competitive-analysis.md`, `docs/rules.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

The 67.3% Python figure is not a shipped configuration. It is the
`descriptor-with-first-party-python` row at
`benchmark/suites/owasp-python.json:57`, and its base is the upstream
`semgrep-rules` repository pinned at `a5ad171`, cloned over the network
(`benchmark/suites/owasp-python.json:63`). That row is marked `shipped: false`
at line 59, and its own note at line 60 says the base directories are not in the
package. The row it builds on gives the reason: LGPL-2.1 with Commons Clause,
opt-in and never bundled (`benchmark/suites/owasp-python.json:39`).

Commons Clause withholds the right to sell a product whose value derives
substantially from the licensed material. Arniko is sold, so a shipped default
built on that corpus would rest its headline detection number on rights nobody
holds. Bundling would also end the offline install, because the directories are
fetched from GitHub rather than shipped in the package.

The repository already took this decision once for registry sets. `p/security-audit`,
`p/secrets` and `p/owasp-top-ten` were the default until they were removed for
the same licence, recorded in `CHANGELOG.md:113` and governed by
[0007](0007-licence-gates-the-run.md).

What was missing is the consequence. `docs/competitive-analysis.md` proposed
closing the Python gap by promoting that row to the shipped default, which
cannot be done without a licence nobody holds.

## Decision

The shipped default stays the three first-party packs, under Apache-2.0 OR
MPL-2.0, and needs no network. No upstream rule set is vendored into the
package. The Python recall gap is closed by writing rules we own for the classes
the OWASP corpus measures and our pack misses, each with a judged fixture.

The upstream rows stay in the suites as opt-in measurements of somebody else's
coverage. A page may cite them as what our rules add beside upstream, never as a
product number.

## Consequences

- **Allowed:** measuring our packs beside an upstream set the operator chose.
- **Forbidden:** bundling `semgrep-rules`, or any `p/…` registry set, to raise
  the shipped number.
- **Cost:** Phase 1 of the roadmap becomes rule authoring rather than a
  configuration flip. Each class needs a rule, a planted defect and a corrected
  fixture in `tests/fixtures/rules/py/`, and a re-run of the Python suite.
- **Disclosure:** `docs/rules.md` states the per-class shipped figures,
  including SQL injection at 0 of 5, so the gap is published rather than
  discovered.
- **Reversal:** a commercial redistribution licence from Semgrep Inc. covering
  the pinned commit. That makes bundling lawful without touching the default
  install's offline property, and it is a purchase, not an engineering task.
