# 0049. Native collection bounds name the running Arniko version

- **Status:** Proposed
- **Date:** 2026-12-29
- **Governs:** `src/extensions/`, `tests/extensions/`, `docs/extensions.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

Native collection parsing previously refused `min-version` and `max-version`
(`src/extensions/rules.ts` at `2cd944c`). A customer therefore could not say
that a collection required a different Arniko build. Comparing against another
rule engine's implementation version would not answer that question. Omitting
the build's version, or silently continuing when it is missing, would make an
unevaluated gate look like a successful collection load.

## Decision

`arniko.rules/1` accepts optional top-level `min-version` and `max-version`
string fields, each containing one strict SemVer version. `loadCheckSet`
compares the running Arniko package version against both inclusive endpoints.
The public parser retains the declared bounds without judging a particular
installation. Loading rejects an invalid bound, an inverted interval, an
unknown or invalid running version, and an out-of-range version, naming the
source and offending field. A bounded collection that is rejected loads no
rules, and its other files cannot conceal the bundle's issue.

`loadCheckSet` accepts an injectable `arnikoVersion` for deterministic tests.
Only an omitted option uses the installed package manifest, resolved relative
to the module in both its source and emitted package layouts. No environment
variable selects a runtime version or disables the gate. These fields say
nothing about an external engine, its native ABI or its compatibility envelope.

## Consequences

- A bounded collection can express which Arniko versions it supports. An
  unbounded one keeps its existing loading behaviour.
- Unsupported or unevaluable bounds are bundle-load failures, not a completed
  scan with no findings and not a partial set of rules.
- The loader performs strict SemVer ordering locally, including prereleases,
  without adding a package dependency. Collection and install metadata must be
  present at the established paths; relocation without `package.json` makes the
  running version unknown and prevents bounded collections from loading.

## What would reverse this

Evidence that source collections need a different compatibility envelope, with
its own authenticated or versioned manifest, would justify a new decision. A
collection field naming an external runtime would need evidence of that runtime
and must not be inferred from these Arniko-version fields.
