# OWASP Benchmark Java 1.2 — the table is withdrawn, pending a re-run

This page used to render one row per rule configuration from five committed runs,
with the shipped pack's row first and presented as "the product". That table was
withdrawn by the maintainer on 22 December 2026, together with every opt-in row
beside it under the file-level convention. None of its figures may be quoted, so
none of them is printed here.

## What the record is

- **corpus:** OWASP Benchmark Java 1.2, 2,740 labelled cases, pinned at
  `gitsha:10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`,
  `sha256:15080b797a664def6a505a6bbaf20c78bc47729f707d5dae900ec8b9aab1ea8f`;
- **runs:** five configurations between 2026-11-24T12:43:27Z and
  2026-11-24T19:11:15Z, engine 0.3.0, code graph on;
- **result documents:** `benchmark/results/owasp-java/<configuration>.json`, still
  committed, one per configuration: `shipped-default`, `semgrep-rules`,
  `semgrep-rules-with-benchmark-crypto`,
  `semgrep-rules-with-benchmark-crypto-fast`, `p-security-audit`.

The documents are the record of what those runs measured. They are not the
claim: a figure is published only when it has a row in
[`benchmarks.md`](benchmarks.md).

## What is citable from this suite

One figure with a committed run: **90.1% TPR at 38.6% FPR**, CWE-matched, for the
pinned `semgrep-rules` pack plus `arniko-crypto-java@1.0.0` with interprocedural
taint off. It is opt-in, it is a triage aid and not a gate, and the crypto pack it
carries lives under `benchmark/`, so no default install has it. Its corpus, pack
digest, command, date and engine version are in
[`benchmarks.md`](benchmarks.md).

Two figures are pending a committed run and are not published: the maintainer's
80.9% TPR at 38.6% FPR for the pinned `semgrep-rules` pack over this corpus, and
one external comparator's number. Neither has a result document in this tree; see
[`benchmarks.md`](benchmarks.md).

The shipped pack's Java detection is unmeasured until a run is committed. Do not
quote a figure for it in the meantime.

## How the page comes back

```sh
arniko benchmark --suite owasp-java --all-configurations --verify \
  --output-dir benchmark/results/owasp-java --report docs/benchmark-owasp-java.md
```

A committed run of that command replaces this page with the rendered table, and
the table's first row is whatever pack a default install runs. Until then this
page is the record.
