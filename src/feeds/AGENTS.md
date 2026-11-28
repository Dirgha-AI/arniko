# `src/feeds/` — the exploit feeds the risk score reads

## Purpose

Give the exploitability factor a producer. `src/scoring/factors.ts` calls those
bands *measured* and names `kev` and `epss` as their sources; this module fetches
CISA KEV, FIRST EPSS and NVD into a local, dated snapshot, and joins a finding's
CVE against it before scoring.

A scan reads the snapshot and never the network. `arniko feeds refresh` fills it.

## Invariants

- **Four answers, and they stay four.** In KEV; EPSS ≥ 0.1 without KEV; read and
  listed by neither; no readable snapshot. The last is `unknown` with a reason and
  is never `none`: collapsing them is the false-clean class this repository has
  already shipped three times. Enforced in `src/feeds/catalog.ts` and driven across
  every feed-state pair by `tests/feeds/catalog.test.ts`.
- **The feeds are asymmetric on purpose.** EPSS may raise the band alone, because
  a high score is a measurement whoever else is missing. It may never lower it:
  only a readable KEV catalogue can establish that nothing exploited is known.
  Both directions are in `src/feeds/catalog.ts` and asserted in
  `tests/feeds/catalog.test.ts`.
- **Every stored file carries its `sha256:` and its row count.** A truncated,
  rewritten or missing file is `malformed` and unusable, never a shorter feed. A
  body that does not parse is refused before it is stored (`src/feeds/store.ts`,
  `src/feeds/refresh.ts`, `tests/feeds/store.test.ts`).
- **A `304` does not restamp the read date.** That date is when the bytes were
  last confirmed; moving it forward would claim a freshness the server never gave
  (`src/feeds/refresh.ts`, `tests/feeds/refresh.test.ts`).
- **A measured factor names its source.** The evidence names the feed, the
  snapshot date and the CVE. An assumed factor carries the reason instead
  (`src/feeds/index.ts`, `src/scoring/risk.ts`,
  `tests/scoring/exploitFeeds.test.ts`).
- **EPSS stays local.** It is free to read and names no licence permitting
  redistribution, so `.arniko/feeds` is gitignored and never served to anyone
  (`src/feeds/index.ts` reads only the local cache; no module here reaches a server
  on the scan path).

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; there is no coverage floor for this directory.

```bash
pnpm vitest run tests/feeds tests/scoring/exploitFeeds.test.ts
```

`parse.test.ts` (the three parsers and every body they refuse), `store.test.ts`
(the digest, the row count, the freshness window, a future-dated snapshot),
`catalog.test.ts` (the four bands and the asymmetry), `refresh.test.ts` (offline
from fixtures, online through an injected fetch: a body, a 304, an outage),
`cli.test.ts` (`arniko feeds` and its exit codes), and
`tests/scoring/exploitFeeds.test.ts` for the wire into the risk number.

## Owner

Department 6 — Corpus and benchmark, which owns the published numbers and cannot
publish one it did not measure. The factor table it feeds is
`docs/risk-model.md`.

## Never

- Never write `kev: false` unless a KEV catalogue was actually read.
- Never treat a parse failure, an empty catalogue or a missing file as a negative
  answer.
- Never commit, serve or redistribute an EPSS snapshot.
- Never fetch on the scan path.
