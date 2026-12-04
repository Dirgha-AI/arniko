# Every published figure, and what produced it

This is the index. A benchmark number in this repository is a reference to a row
here, and a row names five things without which the number is not a measurement:

1. **the corpus** — which suite, pinned to what commit or digested how;
2. **the rule configuration** — which pack ran, by name and by digest;
3. **the command** — one line that reproduces the run;
4. **the date** — when the run happened;
5. **the engine version** — what stamped the result document.

A figure that cannot name all five is not published here. That rule exists
because two documents in this repository once published 90.1% and 18.9% for
"Arniko on OWASP Java" and neither said which pack it meant.

## The one result to read first

The two suites say opposite things about the shipped pack, and both are true.

On **Python** the shipped pack beats both opt-in packs: 59.3% / 15.8% against
42.9% / 30.2% for the pinned `semgrep-rules` and 32.3% / 23.4% for
`p/security-audit`. Our own Python rules cover classes the borrowed packs do not,
and they find more while flagging about half as many safe files.

On **Java** the shipped pack (`rules/first-party` + `arniko-java-web@1.0.0`)
scores 68.3% / 18.4% (61.3% CWE-matched) against 93.9% / 23.5% for
`semgrep-rules` and 93.4% / 17.7% for `p/security-audit`. It is more precise
than `semgrep-rules` (fewer safe files flagged), while still trailing on recall
in classes documented in [`docs/java-first-party-recall.md`](java-first-party-recall.md).

So the product's detection is a Python result and a Java limitation. A reader who
takes one suite for the whole engine is wrong in one direction or the other. That
asymmetry is what the rows below are for.

## The corpora

| id | what it is | who wrote the labels | pinned at |
| --- | --- | --- | --- |
| `owasp-python` | OWASP Benchmark Python 0.1, 1,230 labelled cases | OWASP | `BenchmarkPython@f129148` |
| `owasp-java` | OWASP Benchmark Java 1.2, 2,740 labelled cases | OWASP | `BenchmarkJava@10dfcc5` |
| `corpus` | this repository's own 52-case corpus: 42 vulnerable trees, 42 safe twins, 10 negatives | **Arniko** | `benchmark/corpus`, digest in each report |

The third one is ours. It measures whether the pipeline reports what this project decided a
vulnerability looks like. That is a statement about our opinion as much as about
our detection, and the number is not comparable with an external suite. Anywhere
a number from it appears, it appears with that sentence or a link to it.

## OWASP Python 0.1 — file-level TPR / FPR

| configuration | figure | rules that ran | command | date | engine | document |
| --- | --- | --- | --- | --- | --- | --- |
| `shipped-default` (**the product**) | 59.3% / 15.8% (56.6% CWE-matched) | `path:rules/first-party+pack:arniko-python-web@1.1.0+pack:arniko-java-web@1.0.0`, `sha256:d18fe55d6e8b…` | `arniko benchmark --suite owasp-python --configuration shipped-default --verify --output benchmark/results/owasp-python/shipped-default.json` | 2026-11-24T19:11:47Z | 0.3.0 | [benchmark-owasp-python.md](benchmark-owasp-python.md) |
| `semgrep-rules` (opt-in) | 42.9% / 30.2% (15.7% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, `sha256:f24beea…` | `arniko benchmark --suite owasp-python --configuration semgrep-rules --verify --output benchmark/results/owasp-python/semgrep-rules.json` | 2026-11-24T12:38:51Z | 0.3.0 | [benchmark-owasp-python.md](benchmark-owasp-python.md) |
| `descriptor-with-first-party-python` (opt-in) | 67.3% / 35.0% (61.1% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2+pack:arniko-core-python@1.2.0+pack:arniko-python-web@1.1.0`, `sha256:fd5ee29…` | `arniko benchmark --suite owasp-python --configuration descriptor-with-first-party-python --verify --output benchmark/results/owasp-python/descriptor-with-first-party-python.json` | 2026-11-24T12:39:34Z | 0.3.0 | [benchmark-owasp-python.md](benchmark-owasp-python.md) |
| `descriptor-with-first-party-python-fast` (opt-in) | 65.9% / 30.2% (60.0% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2+pack:arniko-core-python@1.2.0+pack:arniko-python-web@1.1.0`, `sha256:fd5ee29…` | `arniko benchmark --suite owasp-python --configuration descriptor-with-first-party-python-fast --verify --output benchmark/results/owasp-python/descriptor-with-first-party-python-fast.json` | 2026-11-24T12:40:13Z | 0.3.0 | [benchmark-owasp-python.md](benchmark-owasp-python.md) |
| `descriptor-with-first-party-python-first-tag` (opt-in) | 67.3% / 35.0% (45.4% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2+pack:arniko-core-python@1.2.0+pack:arniko-python-web@1.1.0`, `sha256:fd5ee29…` | `arniko benchmark --suite owasp-python --configuration descriptor-with-first-party-python-first-tag --verify --output benchmark/results/owasp-python/descriptor-with-first-party-python-first-tag.json` | 2026-11-24T12:40:55Z | 0.3.0 | [benchmark-owasp-python.md](benchmark-owasp-python.md) |
| `p-security-audit` (opt-in, not pinned) | 32.3% / 23.4% (12.8% CWE-matched) | `registry:p/security-audit`, `unpinned:regis…` | `ARNIKO_ACCEPT_RULE_TERMS=semgrep-security-audit arniko benchmark --suite owasp-python --configuration p-security-audit --verify --output benchmark/results/owasp-python/p-security-audit.json` | 2026-11-24T12:41:07Z | 0.3.0 | [benchmark-owasp-python.md](benchmark-owasp-python.md) |

## OWASP Java 1.2 — file-level TPR / FPR

| configuration | figure | rules that ran | command | date | engine | document |
| --- | --- | --- | --- | --- | --- | --- |
| `shipped-default` (**the product**) | 68.3% / 18.4% (61.3% CWE-matched) | `path:rules/first-party+pack:arniko-python-web@1.1.0+pack:arniko-java-web@1.0.0`, `sha256:d18fe55d6e8b…` | `arniko benchmark --suite owasp-java --configuration shipped-default --verify --output benchmark/results/owasp-java/shipped-default.json` | 2026-11-24T19:11:15Z | 0.3.0 | [benchmark-owasp-java.md](benchmark-owasp-java.md) |
| `semgrep-rules` (opt-in) | 93.9% / 23.5% (84.6% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, `sha256:f24beea…` | `arniko benchmark --suite owasp-java --configuration semgrep-rules --verify --output benchmark/results/owasp-java/semgrep-rules.json` | 2026-11-24T12:43:27Z | 0.3.0 | [benchmark-owasp-java.md](benchmark-owasp-java.md) |
| `semgrep-rules-with-benchmark-crypto` (opt-in; the old 90.1% headline) | 93.9% / 23.5% (93.8% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2+pack:arniko-crypto-java@1.0.0`, `sha256:3f2ae33…` | `arniko benchmark --suite owasp-java --configuration semgrep-rules-with-benchmark-crypto --verify --output benchmark/results/owasp-java/semgrep-rules-with-benchmark-crypto.json` | 2026-11-24T12:45:06Z | 0.3.0 | [benchmark-owasp-java.md](benchmark-owasp-java.md) |
| `semgrep-rules-with-benchmark-crypto-fast` (opt-in) | 91.9% / 39.1% (90.1% CWE-matched) | `gitsha:a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2+pack:arniko-crypto-java@1.0.0`, `sha256:3f2ae33…` | `arniko benchmark --suite owasp-java --configuration semgrep-rules-with-benchmark-crypto-fast --verify --output benchmark/results/owasp-java/semgrep-rules-with-benchmark-crypto-fast.json` | 2026-11-24T12:46:06Z | 0.3.0 | [benchmark-owasp-java.md](benchmark-owasp-java.md) |
| `p-security-audit` (opt-in, not pinned) | 93.4% / 17.7% (83.7% CWE-matched) | `registry:p/security-audit`, `unpinned:regis…` | `ARNIKO_ACCEPT_RULE_TERMS=semgrep-security-audit arniko benchmark --suite owasp-java --configuration p-security-audit --verify --output benchmark/results/owasp-java/p-security-audit.json` | 2026-11-24T12:47:14Z | 0.3.0 | [benchmark-owasp-java.md](benchmark-owasp-java.md) |

## The corpus — Arniko's own labels

| figure | what it counts | rules that ran | command | date | engine | document |
| --- | --- | --- | --- | --- | --- | --- |
| 97.6% recall, 44.0% precision | cases any responsible scanner caught, of 41 vulnerable trees; **our labels, not an independent suite** | `benchmark/rules/`, the pack the corpus ships | `arniko benchmark --corpus benchmark/corpus --rules benchmark/rules --verify --output benchmark/results/corpus.json --report docs/benchmark-report.md` | 2026-11-24T13:45:34Z | 0.3.0 | [benchmark-report.md](benchmark-report.md) |

The corpus page carries a per-scanner breakdown, the per-state accuracy of the
claims, and the false negatives; all of it comes from the same document.

## Where these figures may appear

A figure from the tables above may be quoted in exactly these places, and each
quote names the corpus and the configuration:

- the generated page for its own suite (`docs/benchmark-*-.md`), which is the
  source;
- `README.md`, in the summary table where the shipped column and the opt-in
  columns sit side by side;
- `docs/rules.md`, in the shipped-pack table, which quotes row 1 only;
- a `CHANGELOG.md` entry, as a record of what was claimed on its date;
- `plans/THREAT-POOL-FUNDING.md`, in the table whose rows name their
  configuration, because a funder reads it.

`README.md` quotes no figure. It links here and states the direction of the
result, because a number on the front page holds still while the tree moves.

`tests/benchmark/provenance.test.ts` holds every page and the rules.md table to
the committed result documents in `benchmark/results/`, and fails if the README
quotes a figure again. A figure cannot appear in any of those places without a
row here that a run produced.

## What is not published

- **The old five-reference default pack's Python figure (36.9% / 23.8%).** No run
  in this tree reproduces it and the pack is superseded; the number was removed
  from `CHANGELOG.md` rather than annotated.
- **Opt-in numbers as Arniko's.** A row from `semgrep-rules` or
  `p/security-audit` is a number about somebody else's rules, licensed LGPL-2.1
  plus Commons Clause, which an operator must accept before running. It is never
  quoted as the product's recall.
- **A registry pack's published figure, and a 20-case private set (15.0% recall
  against a Semgrep baseline of 25.0%).** Both were quoted in
  `plans/THREAT-POOL-FUNDING.md`; neither had a corpus, a command or a date in
  this tree, and the second was not kept either. Removed rather than annotated.
- **The `p/security-audit` rows as reproducible to the digit.** The registry
  pack is fetched at scan time and has no commit to pin, so a rerun can apply
  different rules. The rows say "not pinned" instead of printing a digest that
  would be a claim no run could back.
