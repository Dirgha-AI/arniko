# Scoring an external suite

`arniko benchmark --suite <id>` scores Arniko against a suite we did not write.
The corpus in `benchmark/corpus/` measures what we chose to measure; a suite
measures what somebody else decided to plant, with somebody else's labels.

[`benchmarks.md`](benchmarks.md) is the index of every published figure — corpus,
configuration, command, date, engine version. OWASP Java 1.2 was re-run on
24 December 2026 and [`benchmark-owasp-java.md`](benchmark-owasp-java.md) is
rendered from the fresh result documents; the default-install line and the
pinned `semgrep-rules` true-positive rate are rows in the index. The OWASP
Python 0.1 default-install line was re-run on 27 December 2026 and
[`benchmark-owasp-python.md`](benchmark-owasp-python.md) is a record page
carrying the CWE-matched figures. The pinned `semgrep-rules` baseline is the
Python row in the index; the default-install run is a record run, not in the
citable set. The other Python configurations remain the 24 November 2026
record runs. The 22 December 2026 withdrawal of the old file-level table
stands, and `tests/benchmark/provenance.test.ts` fails if a withdrawn figure
reappears in the published copy it guards.

## The rule the whole design serves

**A number we publish must be one a stranger can reproduce, and a case we could
not analyse must never be counted as a pass.** Everything below is a way of
keeping those two sentences true.

## What a run does

```
# every rule configuration the descriptor publishes, one page with a row each
arniko benchmark --suite owasp-java --all-configurations --verify \
  --output-dir benchmark/results/owasp-java --report docs/benchmark-owasp-java.md

# one configuration, to a file of your choosing
arniko benchmark --suite owasp-java --configuration shipped-default --verify \
  --output owasp-java.json
```

`--output` writes the full run, per-finding array included. `--output-dir` writes
one document per configuration, with the array replaced by its count, which is the
form the repository keeps. `--from-dir` re-renders the page from those documents
without scanning.

1. **Materialise the target.** The descriptor pins a commit; the tree is exported
   from a bare mirror under `~/.arniko/suites/`, digested, and the digest is in
   the result. A suite that changed is not the suite that was scored, so a digest
   that does not match is a refusal rather than a warning.
2. **Read the labels the suite publishes.** For OWASP that is
   `expectedresults-<version>.csv`: one row per case with the category, whether
   it is really vulnerable, and its CWE. Nothing is inferred and no label is ever
   edited to match what Arniko found.
3. **Scan once.** A whole-tree suite is one programme and a case is a file inside
   it. The 2,740 Java cases cost one scan of 2,766 files — about a minute — rather
   than 2,740 scans.
4. **Match many.** A detection matches a case when the file matches and the CWE
   matches. The same run is also scored by file alone, which is the convention
   most published readers use. Both numbers are printed because they disagree
   by a factor of two on the same tool.
5. **Score two families of numbers, and two axes inside ours** (below).

## Four outcomes per case, and only four

| outcome | meaning | in the denominator |
| --- | --- | --- |
| `caught` | a matching detection landed on the case | yes |
| `missed` | the case was analysed and nothing matched | yes |
| `excluded` | the case could not be scored, with a reason | no, and it is printed |
| `unscored` | a sample left it out | no |

`caught + missed + excluded + unscored == labelled` is asserted rather than
assumed, because a case nobody loaded is missing from both the numerator and the
denominator. A case whose file was never read is `excluded` with
`unsupported_language` or `scanner_not_run`, never `missed`. Either the language
has no grammar, or the scanner did not run. A scanner that did not run is not a
scanner that found nothing.

Exit code `2` means cases were excluded, so CI is red unless `--allow-partial`
publishes the run marked `comparable: false`.

## The suite's arithmetic, so we are comparable

`TPR = TP / (TP + FN)`, `FPR = FP / (FP + TN)`, `precision = TP / (TP + FP)`,
and OWASP's own `Score = TPR − FPR`. Findings in code the suite does not label are
counted as `unlabelled` and excluded from precision. That code is the suite's own
framework and helper code, and charging a tool for a finding there would be
measuring the suite's coverage gap.

## Our numbers, on two axes

**Detection** asks one question: was the weakness seen. Nothing else decides it.

**Claim accuracy** asks how many of the findings whose state asserts something a
label can check were right. `reachable`/`exploitable` on a case the suite labels
vulnerable is confirmation. A path on a case it labels safe is an over-claim.
`unreachable`/`not_applicable` on a vulnerable case is a false denial.

`present` and an `unknown` with a reason are counted as **unclaimed**. They are
the product describing its own method, not making a claim the labels can refute,
so they appear in neither column. Scoring them as wrong would make honesty
expensive, which is the opposite of what an evidence system is for.

**Evidence** is the third number, and it is where an unclaimed finding costs.
`evidenceCaseRate` is caught cases whose detection carried a path or a proof, over
caught cases. `proofRate` is `null` when nothing was attempted, which reads "not
measured", never 0% or 100%. An `inconclusive` proof is never folded into a
proven one.

Proofs come in two mechanisms, and the result prints the four counters for each.

**`http_request`** starts the target once for its tree, then drives the route the
code graph recorded with a payload. A payload goes in one input channel at a time,
tried in the order **cookie → query → form → header**, and the channel that fired
is recorded. The parameter names come from the handler's own request accessors
(`request.cookies.get("x")`, `request.args.get("x")`, `request.form.get("x")`,
`request.headers.get("x")`), scoped to the handler, never from a per-case table.

The order is a convention applied to every finding, so the per-channel split is
comparable across cases. A handler that reads a channel the driver does not try
gets `inconclusive` with that as the reason.

Each CWE family has a canary, and each canary has an **arrival** test.

Command injection, code injection and deserialisation leave a file at a path the
payload chose. SQL injection returns a seeded row the query's own predicate
excludes. Path traversal returns or reports a file planted outside the directory
the case reads from. XSS reflects a raw tag.

The arrival test looks for the command text, the query text, the traversing path or
the reflected marker. `refuted` requires arrival and no effect. Without arrival
evidence the attempt is `inconclusive`, because a case that truncated or blocked
the payload tested nothing. CWE-90 (LDAP) is tried and refused with a reason: its
effect lives in a directory server the sandbox cannot reach.

**`function_call`** is the older mechanism: call the enclosing function with a
tainted argument. It cannot reach a handler that reads an ambient request, which
is why the request mechanism exists.

**Same state, opposite truth** is its own column. A file can hold a finding that
matches the suite's label and one that does not, under the same state word. A
reviewer reading that output cannot tell which is the planted vulnerability
without redoing the analysis, so the pairs are counted and printed.

## Suites that exist

| id | suite | cases | needs | notes |
| --- | --- | --- | --- | --- |
| `owasp-python` | OWASP Benchmark Python v0.1 | 1,230 (452 vulnerable) | nothing | Flask; the only synthetic suite in a language the graph already modelled; proofable by request |
| `owasp-java` | OWASP Benchmark Java v1.2 | 2,740 (1,415 vulnerable) | Java grammar | servlets and Spring; reachability from servlet overrides and `main` |

Descriptors live in `benchmark/suites/<id>.json`. Adding a suite that reuses one
of the two label formats needs no new code.

## The rules a suite runs

A suite's number is a number about a configuration, so the configuration is
written down and cited. `rules` pins a registry pack at a commit and names the
subdirectories that hold security rules. `rules.extra` names the packs committed
in this repository, by id and semantic version:

```json
"rules": {
  "kind": "git",
  "repo": "https://github.com/semgrep/semgrep-rules.git",
  "commit": "a5ad1714…",
  "subdirs": ["java/lang/security", "java/servlets/security"],
  "extra": [
    { "id": "arniko-crypto-java", "version": "1.0.0", "path": "benchmark/rules/crypto-java.yml" }
  ]
}
```

Both packs run in one opengrep invocation, and the result records the registry
commit beside each pack's id, version and file digest. A run whose pack file does
not declare the version the descriptor names is refused before the scan. A result
citing `arniko-crypto-java 1.0.0` has to be reproducible from the file carrying
that version.

This is also how the report can say where a detection came from. On
`owasp-java` the honest description of the CWE-327 move from 0% to 100% is
narrower than "the rules were missing".

The pinned pack already has a rule for every shape in that category.
`des-is-deprecated` and `desede-is-deprecated` fire on all 130 of those files, and
on our DES and DES-key fixtures too. They are tagged CWE-326, and the suite scores
a rule's first tag, so it counted detected weaknesses as misses.

What the crypto pack adds is the tag the suite scores, plus three shapes with no
registry equivalent. Those three are `ARCFOUR` and RC2/RC5/Blowfish, where the
registry's `use-of-rc4` matches only the literal `"RC4"`; a
`SHA1withRSA`-family signature; and a constant `IvParameterSpec`. All three were
checked by running the pinned pack over our own fixtures.

Every rule in every pack carries a `vulnerable` / `safe` / `negative` fixture and
is exercised by `tests/benchmark/rules.test.ts`; `benchmark/README.md` describes
the layout and what the negative fixture is for.

## What the harness refuses

- **No per-case tuning.** No rule, suppression or config keyed to a case id.
- **One configuration per suite**, named in the result with the rule pack's
  commit and digest. Not the best of several.
- **No number from a suite we did not pin.**
- **No label edited to match what was found.**
- **No silent exclusion.** Every excluded case carries a reason and a count.
