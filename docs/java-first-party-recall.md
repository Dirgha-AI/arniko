# First-party Java recall on OWASP Benchmark 1.2

This page explains where a Java figure for the first-party pack comes from, and
where it is still missing. The per-class measurement below was withdrawn on
22 December 2026 with the rest of the file-level set. The run that produces it has
to be repeated before any of its rates are published again.

What stands is the shape of the result: which classes the pack covers, which it
does not, and the stated reason for each. A rule that cannot see a value is a
design fact, not a number that moves with a scorer.

The pack this page is about is `arniko-core-java` in
`rules/first-party/java.yml`. The corpus is OWASP Benchmark Java v1.2 at
`10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`, and nothing else ran on the tree.

**No figure is published on this page.** A Java number is a row in
[benchmarks](benchmarks.md) or it is not published, and the shipped pack's Java
row is pending a re-run there. When this page and a committed result document
disagree, the document is right and this page is stale.

The rates that stood here came from the `shipped-default` run recorded at
`benchmark/results/owasp-java/shipped-default.json`. The document is still
committed, because a record lets the next run be compared with it. The figures in
it are not a claim and are not to be quoted.

Re-running `arniko benchmark --suite owasp-java --configuration shipped-default
--verify` over the pinned corpus reproduces the measurement. A committed run
republishes it with its date and engine version.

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

`scripts/java-recall.mjs` is the scorer. It reads the corpus's own labels,
`expectedresults-1.2.csv`. It counts a case as detected only when a finding on
that case's file names the case's CWE. Opengrep reports every CWE a rule declares,
so a rule tagged with two CWEs can score in both classes.

It never scores in a class it does not name. A finding in the right file for a
different weakness is not a detection.

To score the pack as it stood before the first-party Java rules landed, run the
same two commands with the pack at `main` before that change. That comparison is
what the next re-run should publish. This page will take its numbers from the
committed documents, not from a table typed by hand.

## What moved, and what did not

Two things account for most of the change, and neither is a rule written for a
case:

- **Six classes had no rule at all** — XSS, weak randomness, trust boundary,
  untrusted cookie data, LDAP injection and XPath injection. They were the bulk of
  the corpus's positives and returned nothing before. (The sixth, the corpus's
  `securecookie` class, is about a missing `Secure` flag, which a rule reading the
  call site cannot see. Our cookie rule is labelled with the weakness it actually
  detects, CWE-565, and scores nothing in that class.)
- **The SQL and file sinks were modelled too narrowly.** The corpus uses the
  framework's one-string APIs (`JDBCtemplate.queryForRowSet(stmt)`) and the
  servlet's other accessors (`getHeaders`, `getParameterNames`). Modelling those
  families, rather than the exact calls in the corpus, is what raised SQL
  injection detection most.

Three classes stay low, and each has a stated reason in the rule's own
`arniko.limitation`:

- **hash** — the corpus selects the digest from `benchmark.properties`, so the
  algorithm is not in the file being scanned. A rule that reads the call site
  cannot see it.
- **cmdi** — the missed cases pass the value through an allow-list helper in
  another class before the process call.
- **pathtraver** — the corpus canonicalises and compares against a root in a
  guard, which is safe and which a syntactic engine reads as tainted.
- **securecookie** — the class is a cookie sent without `Secure`. Our rule reports
  untrusted data in a cookie's value instead, and this page does not claim the flag
  half.

## What the false positives are

The XSS and trust-boundary rules report a value that reaches a sink through a collection (`list.add(param); bar = list.get(1)`). The corpus's safe twin picks a constant out of the same list. A type-aware engine resolves that. An intrafile taint engine does not, and Semgrep CE has the same limit.

The false-positive rate is reported rather than tuned away, because the
alternative is a rule written against the corpus. Until a re-run is committed it
is not reported at all.

## Why this measurement is ours

Before the change, the Java number a scan reported was another engine's. Our pack
had no Java rules, and the Java detector in the default set was not ours. The pack
now detects the majority of the corpus's positives with no other engine running.
That is the first measurement on this corpus that describes our rules rather than
someone else's, and it is why re-running it matters more than quoting it.
