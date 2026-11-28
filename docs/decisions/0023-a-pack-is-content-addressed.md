# 0023. A pack is content-addressed, so a comment is a change to a published number

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `benchmark/rules/`, `rules/`, `benchmark/suites/`, `src/benchmark/`, `docs/benchmark-report.md`
- **Decision owner:** Department 6 — Corpus and benchmark

## Context

A benchmark result cites a digest of the rules that produced it.
`tests/benchmark/provenance.test.ts` recomputes that digest from the bytes of
`rules/first-party/`, `rules/python-web/python-web.yml` and
`rules/java-web/java-web.yml`, plus any pack a suite descriptor names under
`benchmark/rules/`. It fails when the published figure and the tree disagree.

On 24 November I added `# fixtures:` and `# fixture-name:` lines to twelve pack
files so `arniko rules test` could read their layouts. Two comment lines per file,
no rule changed. Both OWASP suites failed their provenance test:

```
FAIL tests/benchmark/provenance.test.ts > owasp-java carries a digest that recomputes
  Expected: "sha256:e27aaa70974a40ae7b569a786ac773..."
  Received: "sha256:9cfdddf15197453fb8b5cba64c6d0a..."
```

I reverted every pack edit rather than ship the command with a migration nobody
owned. The command lands touching no pack file, and each pack's owner adds the
header in the change that also regenerates its provenance.

## Decision

A pack file is content-addressed. Any edit to one, including a comment, changes
the digest a published result cites, so the provenance is regenerated in the same
change and the movement is reported. A tool that cannot read a pack without editing it is not finished. `arniko rules
test` reads the layout a pack declares, and it names what it could not find
instead of writing to the file.

## Consequences

- Adding a header line to a shipped pack is a two-part change: the line, and the
  regenerated digest. A reviewer rejects one without the other.
- `arniko rules test` reports a pack whose layout it cannot match as `untested`
  with the directory it looked for, and suggests the header a person could add.
  It never edits the pack.
- The benchmark pages re-render only when a pack change is deliberate.

## What would reverse this

A provenance scheme that digests the rules' semantics rather than the file bytes,
so a comment does not move the number. Nothing implements that today.
