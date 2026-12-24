# OWASP Benchmark Python 0.1 — the table is withdrawn, pending a re-run

This page used to render one row per rule configuration from six committed runs,
with the shipped pack's row first and presented as "the product". That table was
withdrawn by the maintainer on 22 December 2026, together with every opt-in row
beside it under the file-level convention. None of its figures may be quoted, so
none of them is printed here.

## What the record is

- **corpus:** OWASP Benchmark Python 0.1, 1,230 labelled cases, pinned at
  `gitsha:f1291485808b66e20ddb6b01b10dc71b3df8c8ba`,
  `sha256:6ae082aacf3ab83d8d3772171a86e8b3dffcf7c6a623da90fe610f3a77c96d94`;
- **runs:** six configurations between 2026-11-24T12:38:51Z and
  2026-11-24T19:11:47Z, engine 0.3.0, code graph on;
- **result documents:** `benchmark/results/owasp-python/<configuration>.json`,
  still committed, one per configuration: `shipped-default`, `semgrep-rules`,
  `descriptor-with-first-party-python`,
  `descriptor-with-first-party-python-fast`,
  `descriptor-with-first-party-python-first-tag`, `p-security-audit`.

The documents are the record of what those runs measured. They are not the
claim: a figure is published only when it has a row in
[`benchmarks.md`](benchmarks.md).

## What is citable from this suite

One figure: **15.7% TPR at 9.4% FPR**, CWE-matched, for the pinned
`semgrep-rules@a5ad171` pack alone. That is somebody else's rules — LGPL-2.1 with
Commons Clause, opt-in and never bundled — with none of this package's rules in
the run, and it says nothing about what a default install finds. Its corpus, pack
digest, command, date and engine version are in
[`benchmarks.md`](benchmarks.md).

The shipped pack's Python detection is unmeasured until a run is committed. Do
not quote a figure for it in the meantime.

## How the page comes back

```sh
arniko benchmark --suite owasp-python --all-configurations --verify \
  --output-dir benchmark/results/owasp-python --report docs/benchmark-owasp-python.md
```

A committed run of that command replaces this page with the rendered table, and
the table's first row is whatever pack a default install runs. Until then this
page is the record.
