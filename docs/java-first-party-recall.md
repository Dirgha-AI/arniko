# First-party Java recall on OWASP Benchmark 1.2

This page explains where the Java figure for the first-party pack comes from. It
also says what each class does. The measurement below is re-derived from the
committed `shipped-default` run of 24 December 2026. That run used engine 0.2.2
and opengrep 2.2.0; the document is
`benchmark/results/owasp-java/shipped-default.json`. Its index row is in
[benchmarks.md](benchmarks.md).

The pack this page is about is `arniko-core-java` in
`rules/first-party/java.yml`. The default install also runs `arniko-java-web` in
`rules/java-web/java-web.yml`. The corpus is OWASP Benchmark Java v1.2 at
`10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`. Nothing else ran on the tree.

## The committed run

| | CWE-matched |
| --- | --- |
| True positives | 868 |
| False negatives | 547 |
| True negatives | 1212 |
| False positives | 113 |
| TPR | 61.3% |
| FPR | 8.5% |
| Precision | 88.5% |
| Score (TPR − FPR) | 52.8% |

The CWE-matched convention counts a case as detected only when a finding names
the case's CWE. The finding must be on the case's file. The rendered suite page
[benchmark-owasp-java.md](benchmark-owasp-java.md) prints the file-only column
beside it. The index row quotes the CWE-matched figure.

## By class

| Category | Cases | Positives | TP | FN | FP | TN | TPR | FPR | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cmdi | 251 | 126 | 34 | 92 | 7 | 118 | 27.0% | 5.6% | 21.4% |
| crypto | 246 | 130 | 130 | 0 | 0 | 116 | 100.0% | 0.0% | 100.0% |
| hash | 236 | 129 | 28 | 101 | 0 | 107 | 21.7% | 0.0% | 21.7% |
| ldapi | 59 | 27 | 13 | 14 | 4 | 28 | 48.1% | 12.5% | 35.6% |
| pathtraver | 268 | 133 | 53 | 80 | 20 | 115 | 39.8% | 14.8% | 25.0% |
| securecookie | 67 | 36 | 0 | 36 | 0 | 31 | 0.0% | 0.0% | 0.0% |
| sqli | 504 | 272 | 137 | 135 | 38 | 194 | 50.4% | 16.4% | 34.0% |
| trustbound | 126 | 83 | 33 | 50 | 15 | 28 | 39.8% | 34.9% | 4.9% |
| weakrand | 493 | 218 | 218 | 0 | 0 | 275 | 100.0% | 0.0% | 100.0% |
| xpathi | 35 | 15 | 10 | 5 | 1 | 19 | 66.7% | 5.0% | 61.7% |
| xss | 455 | 246 | 212 | 34 | 28 | 181 | 86.2% | 13.4% | 72.8% |

## How to reproduce

```sh
arniko benchmark --suite owasp-java --configuration shipped-default --verify \
  --output benchmark/results/owasp-java/shipped-default.json
```

The suite page is rendered from the committed documents with:

```sh
arniko benchmark --suite owasp-java --from-dir benchmark/results/owasp-java \
  --report docs/benchmark-owasp-java.md
```

`scripts/java-recall.mjs` is the standalone scorer. It reads the corpus's own
labels, `expectedresults-1.2.csv`. It counts a case as detected only when a
finding names the case's CWE. Opengrep reports every CWE a rule declares. A rule
tagged with two CWEs can score in both classes. It never scores in a class it
does not name. A finding in the right file for a different weakness is not a
detection.

## What moved, and what did not

Two things account for most of the change, and neither is a rule written for a
case:

- **Six classes had no rule at all** — XSS, weak randomness, trust boundary,
  untrusted cookie data, LDAP injection and XPath injection. They were the bulk of
  the corpus's positives and returned nothing before. (The sixth, the corpus's
  `securecookie` class, is about a missing `Secure` flag. A rule reading the call
  site cannot see it. Our cookie rule is labelled with the weakness it actually
  detects, CWE-565. It scores nothing in that class.)
- **The SQL and file sinks were modelled too narrowly.** The corpus uses the
  framework's one-string APIs (`JDBCtemplate.queryForRowSet(stmt)`) and the
  servlet's other accessors (`getHeaders`, `getParameterNames`). Modelling those
  families raised SQL injection detection most. That is not the same as modelling
  the exact calls in the corpus.

Three classes stay low, and each has a stated reason in the rule's own
`arniko.limitation`:

- **hash** — the corpus selects the digest from `benchmark.properties`. The
  algorithm is not in the file being scanned. A rule that reads the call site
  cannot see it.
- **cmdi** — the missed cases pass the value through an allow-list helper in
  another class. That happens before the process call.
- **pathtraver** — the corpus canonicalises and compares against a root in a
  guard. That is safe, and a syntactic engine reads it as tainted.
- **securecookie** — the class is a cookie sent without `Secure`. Our rule reports
  untrusted data in a cookie's value instead. This page does not claim the flag
  half.

## What the false positives are

The XSS and trust-boundary rules report a value that reaches a sink through a collection. One example is `list.add(param); bar = list.get(1)`. The corpus's safe twin picks a constant out of the same list. A type-aware engine resolves that. An intrafile taint engine does not, and Semgrep CE has the same limit.

The false-positive rate is reported rather than tuned away. The alternative is a rule written against the corpus.

## Why this measurement is ours

Before the change, the Java number a scan reported was another engine's. Our pack
had no Java rules, and the Java detector in the default set was not ours. The pack
now detects the majority of the corpus's positives with no other engine running.
That is the first measurement on this corpus that describes our rules rather than
someone else's. It is why re-running it matters more than quoting it.
