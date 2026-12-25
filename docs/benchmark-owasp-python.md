# OWASP Benchmark Python 0.1 — default-install re-run committed 24 December 2026

The default-install configuration of the OWASP Python 0.1 suite was re-run on
24 December 2026 at 2026-12-24T23:38:18Z, on engine 0.2.2, code graph on, and
`benchmark/results/owasp-python/shipped-default.json` was replaced with the
fresh run. The other five configuration documents under
`benchmark/results/owasp-python/` are the 24 November 2026 record runs (engine
0.3.0), kept as the record they are. The 22 December 2026 withdrawal of the old
file-level table stands. This page prints only the CWE-matched convention. The
index rows in [`benchmarks.md`](benchmarks.md) carry the citable figures.

## What the record is

- **corpus:** OWASP Benchmark Python 0.1, 1,230 labelled cases, pinned at
  `gitsha:f1291485808b66e20ddb6b01b10dc71b3df8c8ba`,
  `sha256:6ae082aacf3ab83d8d3772171a86e8b3dffcf7c6a623da90fe610f3a77c96d94`;
- **runs:** `shipped-default` on 2026-12-24T23:38:18Z, engine 0.2.2, code graph
  on; the other five configurations on 2026-11-24 between 2026-11-24T12:38:51Z
  and 2026-11-24T12:41:07Z, engine 0.3.0, code graph on;
- **result documents:** `benchmark/results/owasp-python/<configuration>.json`,
  one per configuration: `shipped-default`, `semgrep-rules`,
  `descriptor-with-first-party-python`,
  `descriptor-with-first-party-python-fast`,
  `descriptor-with-first-party-python-first-tag`, `p-security-audit`.

## What is citable from this suite

Two figures, both CWE-matched.

The default-install line is **56.6% TPR at 12.2% FPR** for `shipped-default`,
the fresh run on engine 0.2.2. That is the pack a default install runs:
`arniko-core`, `arniko-python-web` and `arniko-java-web`. Every other row is a
configuration an operator has to opt into.

The pinned upstream pack alone is **15.7% TPR at 9.4% FPR** for `semgrep-rules`,
from the 24 November 2026 run. That is somebody else's rules — LGPL-2.1 with
Commons Clause, opt-in and never bundled — with none of this package's rules in
the run, and it says nothing about what a default install finds.

| Configuration | What ran | Who gets it | TPR (CWE) | FPR (CWE) |
| --- | --- | --- | --- | --- |
| `shipped-default` | the default install: `arniko-core`, `arniko-python-web` and `arniko-java-web` | every install | 56.6% | 12.2% |
| `semgrep-rules` | the pinned `semgrep-rules` security subdirectories alone | opt-in | 15.7% | 9.4% |
| `descriptor-with-first-party-python` | the pinned `semgrep-rules` subdirectories plus `arniko-core-python` 1.2.0 and `arniko-python-web` 1.1.0 | opt-in | not published | not published |
| `descriptor-with-first-party-python-fast` | the same descriptor with interprocedural taint off | opt-in | not published | not published |
| `descriptor-with-first-party-python-first-tag` | the same descriptor with the CWE tag compared as `first` | opt-in | not published | not published |
| `p-security-audit` | Semgrep `p/security-audit` from the registry, not pinned | opt-in | not published | not published |

`TPR (CWE)` is the suite's own scoring rule: a case is flagged only when a
detection lands in it with the CWE the suite labels. The index rows in
[`benchmarks.md`](benchmarks.md) name the corpus, rule configuration, command,
date and engine version for each citable figure. The result documents hold the
full per-class breakdown and the file-only convention as the record they are;
the four opt-in rows above are the 24 November 2026 record runs and their
figures stay withdrawn until a fresh run is committed.

## How the page comes back

```sh
arniko benchmark --suite owasp-python --all-configurations --verify \
  --output-dir benchmark/results/owasp-python --report docs/benchmark-owasp-python.md
```

A committed run of that command replaces this page with the rendered table. The
table's first row is whatever pack a default install runs.
