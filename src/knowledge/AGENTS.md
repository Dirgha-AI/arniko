# `src/knowledge/` — the energy graph and the Rama decision layer

## Purpose

Turn a finding into a judgement about what it means in an energy environment.
The inputs are the finding and the graph record for the repository it was found
in. The outputs are one impact class from a closed set, a confidence derived by a
statement in this file, and the evidence behind both.

The graph itself is data: 121 records under `handoffs/energy-kg/repos` in the
crew drive, one JSON object per repository, CC0-1.0. Nothing about a repository
is compiled into this module, and adding one never needs a code change.

## Invariants

- **A graph that did not load is not an empty graph.** `loadCorpus` returns
  `loaded` and a reason. The CLI exits **2** on it and writes a document that
  says so. A missing graph never prints an empty, clean-looking table.
- **A repository the graph does not hold gets no class.** It is `unrecognised`
  with the remote that failed to match. No role, boundary or control is invented
  for it, and there is no generic fallback class.
- **Every field states its basis.** `direct`, `documented`, `inferred`,
  `unknown`. A record cannot claim one and give neither a source nor a rationale,
  cannot name a value under `basis: unknown`, and cannot claim deployment without
  the source (`documented`) or the reason (`likely`) that basis requires.
- **An inferred field caps the confidence.** High needs a `reachable` or
  `exploitable` finding and record fields that were read or documented. An
  inferred field caps at medium, an unknown one at low, and a `likely` deployment
  caps at medium.
- **A model decides nothing the rules can decide.** It is asked only where the
  rules returned no class, sees one record, and its answer is discarded unless it
  names that record and returns a class from the closed set.
- **A decline is a decision and is counted.** `summary.declined` and
  `byReason` travel with the document, and the CLI prints both numbers with the
  reason for the difference.
- **The verdict names its rules and its graph.** Every document carries
  `rules: rama/1`, `rulesDigest` and the corpus digest.

## Tests

```bash
pnpm vitest run tests/knowledge
```

`corpus.test.ts`, `identity.test.ts`, `rama.test.ts`, `annotate.test.ts`,
`cli.test.ts`, with fixtures in `tests/fixtures/energy-graph/`. No coverage floor
yet: it gets pinned from a CI figure, never from a local run. The bandit adapter
tests that this work needed are in `tests/scanners/false-clean-contract.test.ts`.

## Owner

Department 6 — Corpus and benchmark.

## Never

- Never widen a claim to make a scan look complete. `undetermined` with a reason
  beats a class invented from a missing field.
- Never let a model answer without record ids, or accept one that cites a record
  it was not shown.
- Never copy a record's fact into code. If a repository changes, its record
  changes; the module does not.
- Never merge a scanned repository into the corpus because it was scanned. A
  record needs a licence read from its own bytes and a role read from its README.
