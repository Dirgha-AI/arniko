# OWASP Benchmark Python 0.1 — all configurations re-run 28 December 2026

All six configurations of the OWASP Python 0.1 suite were re-run on 28 December
2026 between 2026-12-28T02:39:15Z and 2026-12-28T02:41:47Z, on engine 0.3.0,
code graph on. `arniko-core-python` moved to 1.5.0 and `arniko-core-javascript`
to 1.4.0, and two packs joined `rules/first-party/`: `arniko-core-yaml` 1.0.0
and `arniko-core-html` 1.0.0. The new rules cover GitHub Actions pinning,
subresource integrity, SQLAlchemy raw SQL, regex injection and format strings.
They also cover dynamic `urllib` URLs, insecure WebSockets, logger credential
leaks and non-literal imports. None of them fires on the OWASP Python cases, so
the figures did not move from the 27 December 2026 run. The CWE-matched
figures are 56.6% TPR at 12.2% FPR for `shipped-default` and 15.7% TPR at 9.4%
FPR for `semgrep-rules`. The default-install finding count stayed at 476 and
the base descriptor's at 2,009. `semgrep-rules` and `p-security-audit` were
re-run too. `shipped-default` was re-run again at 2026-12-28T14:09:34Z on engine
0.3.1 after the SANC-408 gap packs joined `rules/first-party/`. Its figures and
finding count did not move. The 22 December 2026 withdrawal of
the old file-level table stands. This page prints only the CWE-matched
convention. The index rows in [`benchmarks.md`](benchmarks.md) carry the
citable figures.

## What the record is

- **corpus:** OWASP Benchmark Python 0.1, 1,230 labelled cases, pinned at
  `gitsha:f1291485808b66e20ddb6b01b10dc71b3df8c8ba`,
  `sha256:6ae082aacf3ab83d8d3772171a86e8b3dffcf7c6a623da90fe610f3a77c96d94`;
- **runs:** all six configurations on 2026-12-28 between 02:39:15Z and
  02:41:47Z, and `shipped-default` again at 14:09:34Z on engine 0.3.1; code graph
  on;
- **result documents:** `benchmark/results/owasp-python/<configuration>.json`,
  one per configuration: `shipped-default`, `semgrep-rules`,
  `descriptor-with-first-party-python`,
  `descriptor-with-first-party-python-fast`,
  `descriptor-with-first-party-python-first-tag`, `p-security-audit`.

## What is citable from this suite

One figure is in the citable set, CWE-matched: the pinned upstream pack alone
is **15.7% TPR at 9.4% FPR** for `semgrep-rules`, from the 28 December 2026
run. That is somebody else's rules — LGPL-2.1 with Commons Clause, opt-in and
never bundled — with none of this package's rules in the run, and it says
nothing about what a default install finds.

The default-install line is **56.6% TPR at 12.2% FPR** for `shipped-default`,
the fresh run on engine 0.3.0. That is the pack a default install runs:
`arniko-core`, `arniko-python-web` and `arniko-java-web`. It is a committed
record run and is not in the citable set.

| Configuration | What ran | Who gets it | TPR (CWE) | FPR (CWE) |
| --- | --- | --- | --- | --- |
| `shipped-default` | the default install: `arniko-core`, `arniko-python-web` and `arniko-java-web` | every install — record run, not in the citable set | 56.6% | 12.2% |
| `semgrep-rules` | the pinned `semgrep-rules` security subdirectories alone | opt-in — citable baseline | 15.7% | 9.4% |
| `descriptor-with-first-party-python` | the pinned `semgrep-rules` subdirectories plus `arniko-core-python` 1.5.0 and `arniko-python-web` 1.2.0 | opt-in | not published | not published |
| `descriptor-with-first-party-python-fast` | the same descriptor with interprocedural taint off | opt-in | not published | not published |
| `descriptor-with-first-party-python-first-tag` | the same descriptor with the CWE tag compared as `first` | opt-in | not published | not published |
| `p-security-audit` | Semgrep `p/security-audit` from the registry, not pinned | opt-in | not published | not published |

`TPR (CWE)` is the suite's own scoring rule: a case is flagged only when a
detection lands in it with the CWE the suite labels. The index row in
[`benchmarks.md`](benchmarks.md) names the corpus, rule configuration, command,
date and engine version for the citable figure. The default-install run is
recorded in `benchmark/results/owasp-python/shipped-default.json` and is not a
citable row. The result documents hold the full per-class breakdown and the
file-only convention as the record they are; the opt-in rows above are not
published, and `semgrep-rules` and `p-security-audit` were re-run on 28 December
2026.

## How the page comes back

```sh
ARNIKO_ACCEPT_RULE_TERMS=semgrep-security-audit arniko benchmark --suite owasp-python --all-configurations --verify \
  --output-dir benchmark/results/owasp-python --report docs/benchmark-owasp-python.md
```

A committed run of that command replaces this page with the rendered table. The
table's first row is whatever pack a default install runs.
