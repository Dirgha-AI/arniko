# The scan cache

A second scan of an unchanged tree should not redo the first one's work. Arniko
keeps per-file answers in a content-addressed cache, and an incremental scan
runs the scanner only on the files whose answer cannot be reused.

## What an entry is keyed by

One key is a sha256 over four things, each length-prefixed:

1. the tool's name and version;
2. the rule pack or data snapshot version;
3. the configuration, as canonical JSON with sorted keys;
4. the bytes of the file.

If any of them changes, the key changes, and the entry is a miss. That is the
whole safety argument: a hit means re-running the scanner on the same input
would produce the same answer. An upgraded tool, an edited rule, a new option
and an edited file each invalidate exactly what they should.

The key is over content, not path. A scanner whose answer names the file must
fold the path into the configuration, or return findings that do not carry one.

## What is stored

Only the normalised finding: tool, rule id, severity, file, line, message and a
fingerprint. The fingerprint is a hash of those fields, so the same finding has
the same identity across runs and duplicates collapse.

A credential's value is never stored. The cache holds what a report may hold,
and no more.

## What it refuses

The cache is an optimisation, so every failure in it is a miss:

- a file that is not JSON, or is a version this build does not know;
- a digest that does not match the entries, which is what a tampered or
  half-written file looks like;
- one entry whose shape is wrong, which is dropped while the rest load;
- an entry evicted at the bound, which is simply absent.

None of these throws. The scanner runs, and the cache refills.

## Bounds and persistence

The cache is one JSON file, replaced atomically through a temporary file and a
rename. A reader sees the old complete file or the new one, never half of
either. Entries are bounded by a maximum, and the least recently used is
evicted first. The default bound is 10,000 entries per cache.

## Incremental scans

`incrementalScan` hashes every file, answers hits from the cache, and scans the
misses through the worker pool. Its result carries `reused`, `scanned` and
`failed`. A file whose scan threw is reported with its error and is not cached,
so the next run tries it again.

## The worker pool

`mapPool` runs at most a set number of jobs at once and returns results in
input order. On this 2-core host the default is 2 workers, capped at 4 on a
larger machine. The order of the merged output never depends on the order the
workers finished in.

## The budget test

`tests/performance/scan-cache-budget.test.ts` generates a 200-file tree of
provider-shaped source. It scans the tree cold through the shipped credential
detector, saves the cache, then scans it warm from a fresh cache object. Warm
must be at least 5x faster, and the warm findings must equal the cold ones.

At the commit this was written, on the 2-core host, cold was 178 ms and warm
2.5 ms, a 71x speedup. The ratio is the assertion because absolute times belong
to the host. The test prints both figures, so a failure says what it measured.
