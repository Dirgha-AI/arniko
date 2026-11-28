# 0013. The contract identifier is a URN, and the identifier may move inside a major

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/contract/`, `schema/`, `src/app.ts`, `docs/contract.md`
- **Decision owner:** Department 1 — Platform

## Context

Every document and the schema stamped `https://arniko.dev/schema/findings/2.json`
as their identifier (`schema/findings-2.schema.json`, `src/contract/types.ts`).
That host does not resolve: `getent hosts arniko.dev` exits 2, and a request to
the URL fails at name resolution. `github.com`, `registry.npmjs.org` and
`dirgha.ai` resolve from the same shell.

The one field whose job is to say what a document is named is an address nobody
serves. Every consumer that followed it got a failure instead of the contract.

Two facts constrained the fix. No host Arniko controls serves the schema today.
The public repository `Dirgha-AI/arniko` has no `schema/` directory, and the
package is not on the public npm registry, so no CDN URL resolves either.

And the identifier sits inside the major `arniko.findings/2`, whose rule is that
changes within a major are additive only. The `$schema` is a `const` too, so
moving the value is exactly the kind of change that rule forbids.

## Decision

The identifier is `urn:arniko:findings:2`. A URN names the contract without
asserting a dereferenceable address, which is the true statement about it today.
The canonical bytes are `schema/findings-2.schema.json` in the package. Every
running Arniko serves them at `GET /schema/findings/2.json` with
`application/schema+json`, so an integrator can validate against the exact
document the build writes.

The `$id` and the `$schema` const carry the same value.
`tests/contract/schema-endpoint.test.ts` compares the served bytes to the file.
It also fails if any code string literal points at the dead host.

The identifier moved inside major 2 rather than forcing `arniko.findings/3`. The
previous value identified nothing a consumer could fetch, so no program can have
been validating against that URL. What a consumer may have pinned is the literal
string. That is a one-line change on their side with no change to the document's
shape.

Every field, every required key and every state vocabulary is identical. A future
major exists for shape changes. This record reserves the identifier's move from a
URN to a URL for the same treatment, because that move also changes only the
string.

## Consequences

- Allowed: adding a host later that serves the canonical document. That commit
  changes `$id` and the `$schema` const to that URL, with an ADR and a CHANGELOG
  entry, while the document shape stays the same.
- Forbidden: stamping a URL under a host the project does not control. A test
  fails on any code string literal containing `https://arniko.dev`.
- Forbidden: changing `$id` without changing the const, or either without the
  served route — the test reads all three.
- Costs: a consumer that pinned the old string must update it. The contract
  module and `docs/contract.md` carry the explanation so the change is a
  one-line edit, not an investigation.

## What would reverse this

A host under Arniko's control serving the canonical schema (a delegated domain,
a published package on the public registry, or GitHub Pages on the public
repository). Then the identifier becomes that URL and this record is superseded.
