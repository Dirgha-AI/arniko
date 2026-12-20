# `src/performance/` — the scan's speed work

## Purpose

The machinery that decides how much of a scan has to run again, and the
recorder that says where its time went.

- `cache.ts` — `ContentAddressedCache`: entries keyed by tool version, rule
  pack version, configuration and file bytes; bounded by least-recently-used
  eviction; persisted as one JSON file with an atomic replace and a digest.
- `incremental.ts` — `incrementalScan`: scans only the files whose key is not
  cached, merges deterministically, and reports `reused` / `scanned` / `failed`.
  It also owns the normalised finding shape and its fingerprint.
- `parallel.ts` — `mapPool`: a bounded worker pool whose results are indexed by
  input position whatever order the workers finish in, plus
  `defaultConcurrency()` (cores clamped to 1..4, so 2 on the 2-core host).
- `stages.ts` — the `ARNIKO_STAGES` recorder (see its own header).
- `batch-scanner.ts` — a placeholder. It contains an empty findings loop
  (`const findings: Finding[] = []; // run scanners here`), nothing is wired,
  and no test covers it. A batch runner that returns no findings for every
  repository is the false-clean shape the product forbids, so it must not be
  adopted as-is.

## Invariants

- **A cache hit means the inputs are identical.** Tool version, rule pack,
  config and file content are all in the key. Any one of them changing is a
  miss; a hit is never a guess.
- **An untrustworthy cache is an empty cache.** A corrupt file, an unknown
  format version, a digest mismatch or one malformed entry is dropped and
  counted, never handed out and never a thrown scan.
- **A failed scan is not cached.** An error is not an answer, so the next run
  tries the file again.
- **The merge is deterministic.** The per-file answers come out in input order,
  whatever order the workers completed in.
- **The counts are reported.** `reused` and `scanned` travel with the result,
  because a fast run that skipped everything and one that scanned everything
  must not read the same.
- **Nothing secret is cached.** Only the normalised, reportable finding is
  stored: no credential, no raw matched text.
- **A stub that returns no findings is not a scanner.** It is a placeholder and
  is named as one.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

- `tests/performance/parallel.test.ts` — ordering, the concurrency bound, the
  default, empty input.
- `tests/performance/content-cache.test.ts` — key sensitivity, LRU eviction,
  persistence, corruption and entry rejection, save failure.
- `tests/performance/incremental-scan.test.ts` — warm reuse, one-file
  rescan, version/config misses, persisted reuse, failure not cached,
  deterministic merge, normalisation.
- `tests/performance/scan-cache-budget.test.ts` — a generated 200-file tree,
  cold against warm through the shipped credential detector; warm must be at
  least 5x faster, and one edited file must rescan exactly one file.
- `tests/performance/stages.test.ts` and `tests/performance/scan-budget.test.ts`
  cover the recorder and the whole-scan fixed cost.

## Owner

Department 7 — Release and distribution.

## Never

- Never run `batch-scanner.ts` against a customer's repository list while the
  scan body is empty.
- Never report a batch whose every repository produced zero findings as a
  clean batch.
- Never keep a second copy of the clone/scan logic; when it is needed, it calls
  `ArnikoOrchestrator`.
- Never widen a cache key to make a hit more likely, and never cache a failure.
