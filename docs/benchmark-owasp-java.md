# OWASP Benchmark Java 1.2 — re-run committed 24 December 2026; default install re-run 27 December 2026

The OWASP Java 1.2 suite was re-run on 24 December 2026, between
2026-12-24T20:43:33Z and 2026-12-24T20:45:51Z, on engine 0.2.2, code graph on.
The default-install configuration (`shipped-default`) was re-run again on
27 December 2026 at 2026-12-27T21:10:58Z, on engine 0.3.0, after the rule packs
changed (Python, JavaScript, Go, Java, PHP, Ruby and the Python web pack); its
figures did not move. The other four configuration documents under
`benchmark/results/owasp-java/` are the 24 December 2026 runs. The 22 December
2026 withdrawal of the old file-level table stands. This page prints only the
CWE-matched convention. The index rows in [`benchmarks.md`](benchmarks.md) carry
the citable figures.

## What the record is

- **corpus:** OWASP Benchmark Java 1.2, 2,740 labelled cases, pinned at
  `gitsha:10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`,
  `sha256:15080b797a664def6a505a6bbaf20c78bc47729f707d5dae900ec8b9aab1ea8f`;
- **runs:** `shipped-default` on 2026-12-27T21:10:58Z, engine 0.3.0, code graph
  on; the other four configurations between 2026-12-24T20:43:33Z and
  2026-12-24T20:45:51Z, engine 0.2.2, code graph on;
- **result documents:** `benchmark/results/owasp-java/<configuration>.json`,
  one per configuration: `shipped-default`, `semgrep-rules`,
  `semgrep-rules-with-benchmark-crypto`,
  `semgrep-rules-with-benchmark-crypto-fast`, `p-security-audit`.

## What is citable from this suite

The default-install line is **61.3% TPR at 8.5% FPR**, CWE-matched, for
`shipped-default`. That is the pack a default install runs: `arniko-core`,
`arniko-python-web` and `arniko-java-web`. Every other row is a configuration an
operator has to opt into.

| Configuration | What ran | Who gets it | TPR (CWE) | FPR (CWE) |
| --- | --- | --- | --- | --- |
| `shipped-default` | the default install: `arniko-core`, `arniko-python-web` and `arniko-java-web` | every install | 61.3% | 8.5% |
| `semgrep-rules` | the pinned `semgrep-rules` security subdirectories alone | opt-in | 84.6% | 23.2% |
| `semgrep-rules-with-benchmark-crypto` | the pinned `semgrep-rules` subdirectories plus the crypto pack in `benchmark/rules/crypto-java.yml` | opt-in | 93.8% | 23.2% |
| `semgrep-rules-with-benchmark-crypto-fast` | the same descriptor with interprocedural taint off | opt-in | 90.1% | 38.6% |
| `p-security-audit` | Semgrep `p/security-audit` from the registry, not pinned | opt-in | 83.7% | 17.3% |

`TPR (CWE)` is the suite's own scoring rule: a case is flagged only when a
detection lands in it with the CWE the suite labels. The index rows in
[`benchmarks.md`](benchmarks.md) name the corpus, rule configuration, command,
date and engine version for each citable figure. The result documents hold the
full per-class breakdown and the file-only convention as the record they are.

## How the page comes back

```sh
ARNIKO_ACCEPT_RULE_TERMS=semgrep-security-audit arniko benchmark --suite owasp-java --all-configurations --verify \
  --output-dir benchmark/results/owasp-java --report docs/benchmark-owasp-java.md
```

A committed run of that command replaces this page with the rendered table. The
table's first row is whatever pack a default install runs.
