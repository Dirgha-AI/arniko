# 0031. An unread licence is not permission, and the policy decides

- **Status:** Accepted
- **Date:** 2026-12-20
- **Governs:** `src/compliance/license/`, `docs/license-compliance.md`, `src/cli.ts`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Arniko could write an SBOM (`src/compliance/sbom/`) but nothing read it back as
an obligation. `src/scanners/licensing.ts` is about the licences of the tools
Arniko drives, not the licences of the code it scans, and no product surface
read the dependency licences at all. A tree that shipped strong copyleft at
runtime produced no finding and no gate. A legal review had to read the
lockfile by hand.

The SBOM inventory already carries each component's declared licence as the
manifest wrote it (`src/compliance/sbom/types.ts:33`). Those strings disagree
with each other: `mit`, `MIT License`, `Apache 2.0`, `GPL-2.0+`, and
`MIT OR GPL-3.0-only` all occur. A policy cannot be written over them.

## Decision

The licence reader parses each declared string as an SPDX 2.3 expression and
normalizes every id to its canonical SPDX id. It keeps the original expression
beside it and expands `OR` into alternatives. A component is classified
`permissive`, `weak-copyleft`, `copyleft`, `unknown` or `malformed` by the best
alternative it can be satisfied under.

A malformed expression is never folded into `unknown`. One says the data is
broken; the other says the obligations are unread. Neither is permission.

A component's class is an obligation, not a verdict. The declarative policy
(`arniko.license-policy/1`) decides. Its allow, deny and review lists override
each family's default, and weak copyleft needs a written boundary exception.

The gate uses the three exit codes of the `arniko.policy/1` engine: 0 pass, 1
violation, 2 error. It is fail-closed on an unreadable policy or SBOM. Dev-only
components (`scope: excluded`) are reported separately and fail only when the
policy says so.

## Consequences

- **Allowed:** a permissive runtime tree passes with no policy file. A
  dual-licensed component is judged by the permissive branch it chooses.
- **Forbidden:** calling an unknown or unparsed licence permissive, dropping a
  dev-only component from the report, or accepting a boundary exception with no
  reason or for strong copyleft.
- **Cost:** the class table is a list that has to grow when a new licence
  appears. An id nobody has listed is reviewed rather than allowed, and the
  report pays that cost in review rows, deliberately.
- **Disclosure:** `docs/license-compliance.md` says this is not legal advice.
  It also says a lockfile may state no licence, and that an SPDX document has
  no dev/runtime split.

## What would reverse this

A licence database Arniko could read as a dependency, with an authoritative
classification per id, would replace the hand-maintained list. The decision that
an unread licence is not permission would not change.
