# Every published figure, and what produced it

This is the index. A benchmark number in this repository is a reference to a row
here, and a row names five things without which the number is not a measurement:

1. **the corpus** — which suite, pinned to what commit or digested how;
2. **the rule configuration** — which pack ran, by name and by digest;
3. **the command** — one line that reproduces the run;
4. **the date** — when the run happened;
5. **the engine version** — what stamped the result document.

A figure that cannot name all five is not published here.

## Status, 28 December 2026: OWASP rows re-run after the coverage-gap rules joined the packs

`arniko-core-python` moved to 1.5.0. `arniko-core-javascript` moved to 1.4.0.
`arniko-core-yaml` 1.0.0 and `arniko-core-html` 1.0.0 joined
`rules/first-party/`. The new rules cover nine classes: GitHub Actions
pinning, subresource integrity, SQLAlchemy raw SQL, regex injection, format
strings, dynamic `urllib` URLs, insecure WebSockets, logger credential leaks
and non-literal imports (ADR 0038). None of them fires on a labelled OWASP
Python or Java case. On the Java suite the two markup rules report 96 findings
on unlabelled suite files: 6 GitHub Actions pins and 90 missing-SRI tags. The
Java default-install finding count rose from 1,344 to 1,440. Neither published
figure moved: 56.6% TPR at 12.2% FPR on Python and 61.3% TPR at 8.5% FPR on
Java, CWE-matched.

All six OWASP Python 0.1 configurations were re-run on engine 0.3.0. The runs
are between 2026-12-28T02:39:15Z and 2026-12-28T02:41:47Z. The OWASP Java 1.2
`shipped-default` configuration was re-run at 2026-12-28T02:42:20Z. After the
SANC-408 gap packs joined `rules/first-party/`, both default-install
configurations were re-run on engine 0.3.1: OWASP Java 1.2 at 2026-12-28T14:09:19Z
and OWASP Python 0.1 at 2026-12-28T14:09:34Z. Neither figure moved and the
finding counts stayed at 1,440 and 476. Every
committed document names the rules that ran. The Python default-install
finding count stayed at 476. The base descriptor's count stayed at 2,009. The
other Java configurations keep their 24 December 2026 runs.

## Status, 28 December 2026: claim labels reconciled for the 0.3.0 publish

The citable set below carries its configuration labels. The OWASP Python 0.1
default-install run is a committed record run and is not in the citable set.
The OWASP Java 1.2 pinned `semgrep-rules` row publishes its true-positive rate
only; its false-positive rate is withheld pending a maintainer ruling. The
crypto pack row is an opt-in triage aid, not a gate. The real-repository study
is the pre-sprint baseline; the after-sprint result is recorded in
[`benchmark-real-repos.md`](benchmark-real-repos.md).

## Status, 27 December 2026: default-install rows re-run after the JavaScript pack restored the weak-crypto hash rule

`arniko-core-javascript` moved to 1.3.0: `arniko.weak-crypto.hash.javascript` is
restored behind the crypto-role context filter (`src/triage/cryptoRole.ts`),
without the `createHmac("md5"|"sha1")` patterns.

Both OWASP suites' default-install configuration was re-run on engine 0.3.0.
The Java run is at 2026-12-27T22:12:07Z and the Python run at 2026-12-27T22:12:20Z.
They replace the digests recorded earlier the same day at 21:10 and 21:11.

Neither figure moved: the default install is 61.3% TPR at 8.5% FPR on Java and
56.6% TPR at 12.2% FPR on Python, CWE-matched. The Java default-install line is
in the citable set; the Python default-install line is a record run, not in the
citable set. The restored rule fires only on JavaScript and TypeScript, so
neither suite's findings change. The other configurations keep their committed
runs.

## Status, 27 December 2026: default-install rows re-run after the rule packs changed

`arniko-core-python` 1.4.0, `arniko-core-javascript` 1.2.0,
`arniko-core-go` 2.1.0, `arniko-core-java` 2.1.0, `arniko-core-php` 2.1.0,
`arniko-core-ruby` 2.1.0 and `arniko-python-web` 1.2.0 changed. The
hardcoded-credentials rules now require a secret-shaped literal (twelve
characters or more, letters and digits, no URL, no placeholder word) and treat
URL, path, regex, identifier and name-shaped values as non-secrets.
`arniko.deserialization.python` restricts the `$YAML.load` pattern to
yaml/ruamel receivers and keeps the unsafe ruamel loader forms.
`arniko.sql-injection.javascript` restricts the `$DB.get`/`$DB.all` sinks to
database-like receivers, and `arniko.command-injection.javascript` drops the
bare `exec($CMD)` sink. `arniko.reflected-xss.python` drops
`Response($BODY, ...)`, `arniko.weak-crypto.python` drops `$H.md5`/`$H.sha1`,
`arniko.weak-crypto.ruby` drops the raw digest forms, and
`arniko.weak-crypto.hash.javascript` is pruned. The default-install
configuration of both OWASP suites and the three
`descriptor-with-first-party-python*` configurations were re-run on engine
0.3.0 so the committed digests name the rules that ran. The figures did not
move from the 24 December 2026 runs: the default install is 61.3% TPR at 8.5%
FPR on Java and 56.6% TPR at 12.2% FPR on Python, CWE-matched. Those runs were at
2026-12-27T21:10:58Z (Java) and 2026-12-27T21:11:12Z (Python), superseded by
the 1.3.0 re-run above. The three `descriptor-with-first-party-python*` configurations
were re-run between 2026-12-27T21:12:10Z and 2026-12-27T21:14:04Z. Their
figures did not move and the base descriptor's finding count fell from 2,118
to 2,009. The other Java configurations keep their 24 December 2026 runs;
`owasp-python/semgrep-rules` and `p-security-audit` keep their 24 November 2026
runs.

## Status, 24 December 2026: OWASP Python 0.1 default-install re-run committed

The default-install configuration of the OWASP Python 0.1 suite was re-run on
engine 0.2.2 at 2026-12-24T23:38:18Z, and
`benchmark/results/owasp-python/shipped-default.json` was replaced with the
fresh run. The default-install line now has a committed run with all five
fields, and `docs/benchmark-owasp-python.md` is a record page carrying the
CWE-matched figures. The other five Python configurations are the 24 November
2026 record runs; their figures stay withdrawn until a fresh run is committed.

## Status, 24 December 2026: OWASP Java 1.2 re-run committed

The OWASP Java 1.2 suite was re-run on engine 0.2.2 on 24
December 2026, between 20:42:39Z and 20:45:51Z, and all five configuration
documents under `benchmark/results/owasp-java/` were replaced with the fresh
runs. The default-install line and the pinned `semgrep-rules` line now have
committed runs with all five fields, and `docs/benchmark-owasp-java.md` is a
record page carrying the CWE-matched figures.

The table withdrawn on 22 December 2026 stays withdrawn: the figures it carried
from the 24 November 2026 runs are not republished from those old runs. A fresh
run that reproduces a value is a new measurement with its own provenance, and
the rows below name the run that produced each figure.

## Status, 22 December 2026: the file-level table is withdrawn

Every figure this page published for the shipped pack, and every opt-in figure
that stood beside it under the file-level convention, was withdrawn by the
maintainer on 22 December 2026. None of them may be quoted, in a README, a
documentation page, a deck, a pitch or a funding plan. None of them appears in
this repository's published copy.

The runs and their result documents stay committed under `benchmark/results/`. A
record lets the next run be compared with the last one. A record is not a claim,
though, and nothing in a result document is published until it has a row in the
citable set below.

### The configurations the withdrawn table covered

Every row of it is accounted for here, so a configuration cannot leave the
published record without a word. Each still has its committed result document
under `benchmark/results/<suite>/<configuration>.json`, and each has a command
that re-runs it:

- OWASP Python 0.1: `shipped-default` (re-run on 28 December 2026, engine
  0.3.1), `semgrep-rules` (re-run on 28 December 2026),
  `descriptor-with-first-party-python`,
  `descriptor-with-first-party-python-fast`,
  `descriptor-with-first-party-python-first-tag`, `p-security-audit` (all
  re-run on 28 December 2026);
- OWASP Java 1.2: `shipped-default` (re-run on 28 December 2026, engine
  0.3.1), `semgrep-rules`, `semgrep-rules-with-benchmark-crypto`,
  `semgrep-rules-with-benchmark-crypto-fast`, `p-security-audit` — the other
  four re-run on 24 December 2026 (engine 0.2.2).

The file-level figures of the 24 November 2026 runs are withheld, including the
ones whose CWE-matched figure the citable set publishes. A run and a convention
together make a figure; retaining the old run does not republish the number. The
fresh Java page and the fresh Python default-install run print only the
CWE-matched convention, and the index rows below quote only the CWE-matched
figures.

## The citable set

| figure | corpus | rule configuration | command | date | engine | record |
| --- | --- | --- | --- | --- | --- | --- |
| 15.7% TPR / 9.4% FPR, CWE-matched | OWASP Python 0.1, 1,230 labelled cases, `gitsha:f1291485808b`, `sha256:6ae082aa…` | pinned `semgrep-rules@a5ad171` alone, `sha256:f24beea…` — opt-in, somebody else's rules, LGPL-2.1 with Commons Clause, never bundled | `arniko benchmark --suite owasp-python --configuration semgrep-rules --verify --output benchmark/results/owasp-python/semgrep-rules.json` | 2026-12-28T02:39:42Z | 0.3.0 | [owasp-python/semgrep-rules.json](../benchmark/results/owasp-python/semgrep-rules.json) |
| 61.3% TPR / 8.5% FPR, CWE-matched | OWASP Java 1.2, 2,740 labelled cases, `gitsha:10dfcc54ad02`, `sha256:15080b79…` | the default install: `arniko-core`, `arniko-python-web` and `arniko-java-web`, bundled under Apache-2.0 OR MPL-2.0, no network — **what a default install gets** | `arniko benchmark --suite owasp-java --configuration shipped-default --verify --output benchmark/results/owasp-java/shipped-default.json` | 2026-12-28T14:09:19Z | 0.3.1 | [owasp-java/shipped-default.json](../benchmark/results/owasp-java/shipped-default.json) |
| 84.6% TPR (FPR withheld), CWE-matched | OWASP Java 1.2, 2,740 labelled cases, `gitsha:10dfcc54ad02`, `sha256:15080b79…` | pinned `semgrep-rules@a5ad171` alone, `sha256:f24beea…` — opt-in, somebody else's rules, LGPL-2.1 with Commons Clause, never bundled | `arniko benchmark --suite owasp-java --configuration semgrep-rules --verify --output benchmark/results/owasp-java/semgrep-rules.json` | 2026-12-24T20:43:33Z | 0.2.2 | [owasp-java/semgrep-rules.json](../benchmark/results/owasp-java/semgrep-rules.json) |
| 90.1% TPR / 38.6% FPR, CWE-matched | OWASP Java 1.2, 2,740 labelled cases, `gitsha:10dfcc54ad02`, `sha256:15080b79…` | pinned `semgrep-rules` plus `arniko-crypto-java@1.0.0` (`sha256:3f2ae33…`), interprocedural taint off — opt-in, a triage aid and not a gate | `arniko benchmark --suite owasp-java --configuration semgrep-rules-with-benchmark-crypto-fast --verify --output benchmark/results/owasp-java/semgrep-rules-with-benchmark-crypto-fast.json` | 2026-12-24T20:45:04Z | 0.2.2 | [owasp-java/semgrep-rules-with-benchmark-crypto-fast.json](../benchmark/results/owasp-java/semgrep-rules-with-benchmark-crypto-fast.json) |

All four figures are the CWE-matched convention: a case counts as detected only
when a finding in it carries the CWE the suite labels. The first is about the
pinned upstream pack on Python, not about this package's rules. The second is
the default-install line on Java: the three packs the package ships, which is
what `arniko scan` applies when no rule source is named. The third is the pinned
upstream pack alone on Java, opt-in and never bundled; its false-positive rate
is withheld pending a maintainer ruling. The fourth carries the crypto pack that
lives under `benchmark/`, so it prices a triage aid an operator opts into;
nothing gates on it.

### Record runs not in the citable set

These runs are committed under `benchmark/results/` as the record they are. They
are not in the citable set, so their figures are not quoted as published
figures.

- **OWASP Python 0.1 `shipped-default`** — the default install (`arniko-core`,
  `arniko-python-web` and `arniko-java-web`): 56.6% TPR / 12.2% FPR, CWE-matched.
  Run 2026-12-28T14:09:34Z on engine 0.3.1; record
  `benchmark/results/owasp-python/shipped-default.json`. Not in the citable set.
- **OWASP Java 1.2 `semgrep-rules-with-benchmark-crypto`** — pinned
  `semgrep-rules` plus the crypto pack in `benchmark/rules/crypto-java.yml`,
  opt-in. Run 2026-12-24 on engine 0.2.2; record
  `benchmark/results/owasp-java/semgrep-rules-with-benchmark-crypto.json`. Its
  figures are withheld pending a maintainer ruling.
- **OWASP Java 1.2 `p-security-audit`** — Semgrep `p/security-audit` from the
  registry, not pinned, opt-in. Run 2026-12-24 on engine 0.2.2; record
  `benchmark/results/owasp-java/p-security-audit.json`. Not published.
- **OWASP Python 0.1 `descriptor-with-first-party-python`,
  `descriptor-with-first-party-python-fast`,
  `descriptor-with-first-party-python-first-tag` and `p-security-audit`** —
  opt-in descriptors, re-run 2026-12-28 on engine 0.3.0. Not published.

### Pending a committed run

One figure is cited by the maintainer and has no result document in this tree.
It is named here so the record is complete, not so it can be quoted: it has no
five fields, so it is not published.

- **An external comparator at full TPR with a high false-positive rate.** A
  number about another engine's rules, used internally to place Arniko against
  one rival's rule set. The engine is not named in this repository, which is
  external copy, and the figure is not published here until a run is committed.

The maintainer's earlier OWASP Java figure for the pinned `semgrep-rules` pack
is superseded by the committed re-run above. The re-run does not reproduce the
earlier figure, so that figure is not published.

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

## The corpus — Arniko's own labels

| figure | what it counts | rules that ran | command | date | engine | document |
| --- | --- | --- | --- | --- | --- | --- |
| 97.6% recall, 44.0% precision | cases any responsible scanner caught, of 41 vulnerable trees; **our labels, not an independent suite** | `benchmark/rules/`, the pack the corpus ships | `arniko benchmark --corpus benchmark/corpus --rules benchmark/rules --verify --output benchmark/results/corpus.json --report docs/benchmark-report.md` | 2026-11-24T13:45:34Z | 0.3.0 | [benchmark-report.md](benchmark-report.md) |

The corpus page carries a per-scanner breakdown, the per-state accuracy of the
claims, and the false negatives; all of it comes from the same document.

## Real-repository precision study

A separate measurement asks what the default install reports on real code. It
covers 32 public repositories and 1,630,799 non-blank source lines. The default
install produced 166 findings; 136 non-informational alerts were labelled by
three independent models. Four alerts with no majority went to an adjudication
pass. It is not a TPR/FPR figure and is not a row of the citable table. The page
is [benchmark-real-repos.md](benchmark-real-repos.md) and the records are under
`benchmark/real-repos/`.

## Where these figures may appear

A figure from the citable table may be quoted in exactly these places, and each
quote names the corpus and the rule configuration:

- the page for its own suite (`docs/benchmark-owasp-*.md`), which carries it
  beside the record it came from;
- `docs/java-first-party-recall.md`, which re-derives the Java default-install
  figures from the committed run;
- `docs/rules.md`, where a rule-pack decision is discussed;
- `RELEASE-NOTES-v0.3.0.md`, which quotes only the citable set with its
  configuration labels;
- a `CHANGELOG.md` entry, as a record of what was claimed on its date.

`tests/benchmark/provenance.test.ts` holds those pages to this index. A quoted
figure has to be a row of the citable table, and a row's date and engine have to
agree with the result document it names. A figure from the withdrawn set, anywhere
in the published copy, fails the run.

## What is not published

- **The withdrawn set.** The shipped pack's figures and the opt-in figures beside
  them, under the file-level convention, from the 24 November 2026 runs. Withdrawn
  on 22 December 2026; see the status section above. They are not listed here,
  because a list of numbers is a thing that gets copied.
- **The old five-reference default pack's Python figure.** No run
  in this tree reproduces it and the pack is superseded; the number was removed
  from `CHANGELOG.md` rather than annotated.
- **Opt-in numbers as Arniko's.** A row from `semgrep-rules` or
  `p/security-audit` is a number about somebody else's rules, licensed LGPL-2.1
  plus Commons Clause, which an operator must accept before running. It is never
  quoted as the product's recall, including the citable Python row above, which
  measures the pinned upstream pack with none of our rules in the run.
- **A registry pack's published figure, and a 20-case private set measured against
  an external comparator.** Both were quoted in
  `plans/THREAT-POOL-FUNDING.md`; neither had a corpus, a command or a date in
  this tree, and the second was not kept either. Removed rather than annotated.
- **A registry pack's figure as reproducible to the digit.** The registry pack is
  fetched at scan time and has no commit to pin, so a rerun can apply different
  rules. A row for it says "not pinned" instead of printing a digest that would be
  a claim no run could back.
