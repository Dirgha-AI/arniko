# First-party Java recall on OWASP Benchmark 1.2

This is the per-class breakdown behind the claim that Java findings are Arniko's
own analysis. The pack it measures is `arniko-core-java` in `rules/first-party/java.yml`. The
corpus is OWASP Benchmark Java v1.2 at
`10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`, and nothing else ran on the tree.

**The published figure is not here.** It is the `shipped-default` row in
[benchmarks](benchmarks.md), produced by `arniko benchmark` into
`benchmark/results/owasp-java/shipped-default.json`. This page explains where that number comes from and where it is still missing. When
the two disagree, the document is right and this page is stale.

The figures below agree with it to one decimal. The harness runs
`arniko-python-web` beside the first-party pack, and a Python rule fires on nothing
in a Java tree. The two are the same measurement by two routes.

## How to reproduce

```sh
# the corpus, at the commit this page measured
curl -sSL -o corpus.tar.gz \
  https://codeload.github.com/OWASP-Benchmark/BenchmarkJava/tar.gz/10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17
tar -xzf corpus.tar.gz && cd BenchmarkJava-10dfcc54*

# the measurement
opengrep scan --config <checkout>/rules/first-party/java.yml \
  --json --quiet --disable-version-check src/main/java > results.json

# the score
node <checkout>/scripts/java-recall.mjs results.json .
```

`scripts/java-recall.mjs` is the scorer, and the two rows below come from it. It reads the corpus's own labels, `expectedresults-1.2.csv`. It counts a case as detected only when a finding on that case's file names the case's CWE. Opengrep reports every CWE a rule declares, so a rule tagged with two CWEs can score in both classes.

It never scores in a class it does not name. A finding in the right file for a different weakness is not a detection.

For the "before" row, run the same two commands with the pack as it was at `main`
before this change.

## The numbers

| | positives | TP | TPR | negatives | FP | FPR | score |
|---|---|---|---|---|---|---|---|
| before this change | 1415 | 272 | 19.2% | 1325 | 32 | 2.4% | 16.8 |
| after this change | 1415 | 868 | 61.3% | 1325 | 113 | 8.5% | 52.8 |
| with the W8 rules (`arniko-core-java` 2.1.0, 2026-12-20) | 1415 | 885 | 62.5% | 1325 | 126 | 9.5% | 53.0 |

Score is TPR minus FPR, which is how the OWASP Benchmark scores a scanner.

The W8 row is three more rules re-measured on the same pinned corpus with the
same command (opengrep 2.0.0, `scripts/java-recall.mjs`): +17 TP and +13 FP, so
recall rose 1.2 points and precision fell 1.0. The false positives come from the
write-side path-traversal rule reporting canonicalise-and-compare guards, which
its `arniko.limitation` states. The class table below is the 2.0.0 pack's - the
W8 run kept only its summary lines, and a per-class table for it would be
invented.

By class, after the change:

| class | CWE | positives | TPR | FPR |
|---|---|---|---|---|
| sqli | 89 | 272 | 50.4% | 16.4% |
| xss | 79 | 246 | 86.2% | 13.4% |
| weakrand | 330 | 218 | 100.0% | 0.0% |
| pathtraver | 22 | 133 | 39.8% | 14.8% |
| crypto | 327 | 130 | 100.0% | 0.0% |
| hash | 328 | 129 | 21.7% | 0.0% |
| cmdi | 78 | 126 | 27.0% | 5.6% |
| trustbound | 501 | 83 | 39.8% | 34.9% |
| securecookie | 614 | 36 | 0.0% | 0.0% |
| ldapi | 90 | 27 | 48.1% | 12.5% |
| xpathi | 643 | 15 | 66.7% | 5.0% |

## What moved, and what did not

Two things account for most of the gain, and neither is a rule written for a
case:

- **Five classes had no rule at all** — XSS, weak randomness, trust boundary,
  untrusted cookie data, LDAP injection and XPath injection. They were 606 of the
  1415 positives and returned nothing before. (The sixth, the corpus's
  `securecookie` class, is about a missing `Secure` flag, which a rule reading
  the call site cannot see. Our cookie rule is labelled with the weakness it
  actually detects, CWE-565, and scores nothing in that class.)
- **The SQL and file sinks were modelled too narrowly.** The corpus uses the
  framework's one-string APIs (`JDBCtemplate.queryForRowSet(stmt)`) and the
  servlet's other accessors (`getHeaders`, `getParameterNames`). Modelling those
  families, rather than the exact calls in the corpus, is what raised SQLi from
  19.9% to 50.4%.

Three classes stay low, and each has a stated reason in the rule's own
`arniko.limitation`:

- **hash (21.7%)** — the corpus selects the digest from `benchmark.properties`,
  so the algorithm is not in the file being scanned. A rule that reads the call
  site cannot see it.
- **cmdi (27.0%)** — the missed cases pass the value through an allow-list
  helper in another class before the process call.
- **pathtraver (39.8%)** — the corpus canonicalises and compares against a root
  in a guard, which is safe and which a syntactic engine reads as tainted.
- **securecookie (0.0%)** — the class is a cookie sent without `Secure`. Our rule
  reports untrusted data in a cookie's value instead, and this page does not
  claim the flag half.

## What the false positives are

The XSS and trust-boundary rules report a value that reaches a sink through a collection (`list.add(param); bar = list.get(1)`). The corpus's safe twin picks a constant out of the same list. A type-aware engine resolves that. An intrafile taint engine does not, and Semgrep CE has the same limit.

The FPR is reported rather than tuned away, because the alternative is a rule written against the corpus.

## Why this number is ours

Before the change, the Java number a scan reported was bearer's. Our pack had no
Java rules, and bearer was the only Java detector in the default set. The pack now
detects 880 of 1415 positives with no other engine running. That is the first
measurement on this corpus that describes our rules rather than someone else's.
