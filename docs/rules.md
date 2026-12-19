# Rule sources, licences and provenance

A finding is a rule firing.

Arniko may invoke a scanner CLI as a separate process, without that tool's licence
reaching the product. The rules a scanner applies *are* the detection, though, so
shipping a rule set is shipping its expression. Rule sources are therefore governed
in one place (`src/scanners/ruleSources.ts`). The default is our own pack, and every
finding records the source it came from.

## What this replaced, and why

Until this change the default was five registry references fetched at scan time:

```ts
// src/scanners/opengrep.ts, before
export const DEFAULT_RULES = ['p/security-audit', 'p/secrets', 'p/owasp-top-ten', 'p/javascript', 'p/typescript'];
```

Two problems, and neither is fixable by documenting it:

1. **Licence.** `semgrep/semgrep-rules` and `opengrep/opengrep-rules` are what a
   `p/…` reference resolves to, and both are LGPL-2.1 **plus Commons Clause v1.0**.
   That was read from each repository's `LICENSE` on 24 November 2026. The Commons
   Clause withholds the right to sell a product whose value derives substantially
   from those rules. Arniko's detections derived from them by default, so the
   product was built on rights nobody had obtained.
2. **Air-gapped installs.** A `p/…` reference is resolved over the network. Ran
   with no route to the registry, `opengrep --config p/security-audit` does not
   fail fast: it hangs. Measured on 24 November 2026 with `HTTP(S)_PROXY` pointed
   at a dead port, the process was killed at 90 s having written nothing at all.
   Through the adapter that is a timeout failure after five minutes. So the same
   code had a licence problem on a connected machine and no detection on an
   isolated one.

## The registry

Every rule set the product can use is an entry in `RULE_SOURCES`. The gate reads
that entry rather than a list of names. Each carries:

| field | question it answers |
| --- | --- |
| `origin` | whose expression is it: `first-party`, `registry` or `operator` |
| `locator` | what is passed to `--config` |
| `licence.spdx` | the licence, with a `LicenseRef-` where the licence is not an SPDX id |
| `licence.redistributable` | may Arniko ship these rules inside its own package |
| `licence.commercialUse` | may a customer use them as part of their own commercial work |
| `licence.hostable` | may Arniko run them on its own infrastructure for a customer |
| `bundled` | do the rules travel with the package |
| `optIn` | must the operator name the source and accept its terms |
| `offline` | `available` (on disk) or `unavailable` (fetched at scan time) |
| `covers` | the classes the set is claimed to cover |

| id | source | licence | redistributable | hosted | offline |
| --- | --- | --- | --- | --- | --- |
| `arniko-core` | our own pack, `rules/first-party/` | Apache-2.0 OR MPL-2.0 | yes | yes | available |
| `arniko-python-web` | our own pack, `rules/python-web/` | Apache-2.0 OR MPL-2.0 | yes | yes | available |
| `arniko-java-web` | our own pack, `rules/java-web/` | Apache-2.0 OR MPL-2.0 | yes | yes | available |
| `semgrep-security-audit` | `p/security-audit` | LGPL-2.1 AND Commons Clause 1.0 | no | no | unavailable |
| `semgrep-secrets` | `p/secrets` | LGPL-2.1 AND Commons Clause 1.0 | no | no | unavailable |
| `semgrep-owasp-top-ten` | `p/owasp-top-ten` | LGPL-2.1 AND Commons Clause 1.0 | no | no | unavailable |
| `semgrep-javascript` | `p/javascript` | LGPL-2.1 AND Commons Clause 1.0 | no | no | unavailable |
| `semgrep-typescript` | `p/typescript` | LGPL-2.1 AND Commons Clause 1.0 | no | no | unavailable |
| `semgrep-python` | `p/python` | LGPL-2.1 AND Commons Clause 1.0 | no | no | unavailable |
| `operator-supplied` | any path you pass | `LicenseRef-Operator-Supplied` | no | no | available |

The Commons Clause sets are `commercialUse: true` and `redistributable: false`. A
customer running them over their own code is not the sale the clause withholds, and
Arniko shipping them is. `hostable: false` is the same field, and the same gate, that
Bearer's Elastic-2.0 registration uses (`src/scanners/licensing.ts`). A hosted
deployment excludes them with the licence named.

## The default: our own six classes

`rules/first-party/` covers, for JavaScript, TypeScript, Python, Java, C#, C,
Go, Kotlin, PHP, Ruby, Scala and Swift:

| class | CWE | what it looks for |
| --- | --- | --- |
| `command-injection` | CWE-78 | request data reaching a shell or process invocation |
| `sql-injection` | CWE-89 | request data concatenated into a statement |
| `path-traversal` | CWE-22 | request data used as a filesystem path |
| `deserialization` | CWE-502 | untrusted input reaching a deserialiser |
| `hardcoded-credentials` | CWE-798 | a credential-shaped name assigned a literal |
| `weak-crypto` | CWE-327 | MD5, SHA-1, DES, RC4, legacy TLS |

Every rule declares `metadata.cwe`, `metadata.owasp`, `metadata.category` and the
class (`metadata.arniko.class`). It also declares `metadata.arniko.limitation`, which
is the point: a sentence saying where our rule is weaker than the registry's
equivalent. A reviewer can read the weakness in the rule itself instead of
discovering it as a missed finding. `tests/scanners/first-party-rules.test.ts` fails
if any rule loses that field.

The pack ships in the npm package (`"files": ["rules", …]`) and is resolved relative
to the module. A checkout and an install therefore find it the same way.

### The classes a language adds

Beyond the six, a language file carries the mistakes that belong to it. The coverage
test reads `FIRST_PARTY_CLASSES_BY_LANGUAGE` in `src/scanners/ruleSources.ts`. A class
a pack declares but the map does not name fails the suite:

| language | classes beyond the shared six |
| --- | --- |
| Java | `xss`, `weak-randomness`, `trust-boundary`, `insecure-cookie`, `ldap-injection`, `xpath-injection` (from `rules/java-web/`) |
| Go | `template-injection`, `insecure-tls` |
| Ruby | `code-injection`, `mass-assignment` |
| PHP | `code-injection`, `file-inclusion` |
| C | `buffer-overflow`, `format-string` |
| Kotlin | `weak-randomness`, `insecure-tls` |
| Scala | `xxe`, `weak-randomness` |

Each pack's header records where its rules came from. Go follows gosec's checks
through GitLab's MIT mirror of them. Scala follows GitLab's MIT `scala/` rules.
C is written here, because GitLab's C tree is GPL-2.0.

Kotlin is written here, because no permissively licensed pack covers it.

The Go, Ruby and PHP files at 2.0.0 replace packs that flagged the fixes as well as
the defects. `docs/language-packs-recall.md` says which findings those were.

## The second pack: `arniko-python-web`

`rules/python-web/` is a class pack for one language. It is a separate source
(`arniko-python-web`) rather than twelve more rules in the shared one.
`arniko-crypto-java` is separate for the same reason: a web framework has a class a
language does not. `xpath-injection` means something in Flask and nothing in a
Java batch job.

The shared pack's contract is that every class it claims holds in every language it
supports. Both packs run by default. A Python rule does not fire on a Java file, so
the second pack costs a non-Python scan a second engine invocation and no findings.

| class | CWE | what it looks for |
| --- | --- | --- |
| `weak-randomness` | CWE-330 | a session, cookie or JWT value built from `random` |
| `weak-crypto` | CWE-328 | an MD5 or SHA-1 digest, including `hashlib.new(name)` |
| `path-traversal` | CWE-22 | request data reaching `codecs.open`, `pathlib` or the send helpers |
| `xpath-injection` | CWE-643 | request data in an XPath handed to `lxml` or `elementpath` |
| `ldap-injection` | CWE-90 | request data in an LDAP filter handed to `search` |
| `trust-boundary` | CWE-501 | request data used as the *key* of a session or cache store |
| `code-injection` | CWE-94 | request data reaching `eval`, `exec` or `compile` |
| `open-redirect` | CWE-601 | a redirect target taken from the request |
| `insecure-cookie` | CWE-614 | `set_cookie(..., secure=False)` |
| `xxe` | CWE-611 | external entities switched on, or an untrusted document parsed |
| `xss` | CWE-79 | request data reaching the response body without escaping |

Every rule in it carries the same `metadata.arniko.limitation`. Every rule has
three fixtures under `rules/python-web/fixtures/`: `vulnerable`, `safe`, and a
`negative` that looks wrong and is not. `tests/scanners/web-pack-rules.test.ts`
runs the real engine and fails if a rule misses its vulnerable file, fires on its
twin, or fires on the neighbour's negative.

## The third pack: `arniko-java-web`

A pack declared for one language runs only when the scan's target holds a file
of that language. The adapter runs one engine invocation per source. A Python tree
used to pay about 120 ms for the Java pack, and a Java tree the same for the
Python one. The census is a directory walk that stops at the first matching name:
0.1–6 ms over the trees measured here, against 119–127 ms for the invocation it
saves.

A tree the walk could not finish, or a target it could not read, keeps
every pack. A pack left out is recorded in `excludedRuleSources` with the
reason: a class nobody looked at is not a class that came back clean.

`rules/java-web/` holds the five classes OWASP Benchmark Java does not measure.
The suite scores injection, path traversal, weak crypto, trust boundaries and
XSS. A Java service that verifies no JWT and leaves DOCTYPE enabled therefore
scores the same as one that does neither.

| class | CWE | what it looks for |
| --- | --- | --- |
| `null-cipher` | CWE-327 | `new NullCipher()`, which encrypts nothing |
| `rsa-no-padding` | CWE-780 | a `Cipher` in `RSA/…/NoPadding` |
| `short-rsa-key` | CWE-326 | an RSA key generated below 2048 bits |
| `hardcoded-crypto-key` | CWE-321 | a `SecretKeySpec` built from a literal |
| `constant-gcm-nonce` | CWE-323 | a GCM nonce from a string literal |
| `jwt-none-algorithm` | CWE-347 | `Algorithm.none()`, `SignatureAlgorithm.NONE` |
| `jwt-unverified-parse` | CWE-347 | `JWT.decode`, `parseClaimsJwt`, a keyless `parse()` |
| `jwt-hardcoded-secret` | CWE-798 | an HMAC secret written as a literal |
| `csrf-disabled` | CWE-352 | CSRF switched off in `HttpSecurity` |
| `permit-all-requests` | CWE-284 | `anyRequest().permitAll()`, a matcher of `"/**"` |
| `security-ignored` | CWE-284 | `WebSecurity.ignoring()` with `"/**"` |
| `documentbuilder-xxe` | CWE-611 | a `DocumentBuilderFactory` with no hardening |
| `saxparser-xxe` | CWE-611 | a `SAXParserFactory` with no hardening |
| `xmlinputfactory-xxe` | CWE-611 | a StAX factory with entities at the default |
| `ssrf-request-url` | CWE-918 | a request value used as a URL |

Three of these — `null-cipher`, `rsa-no-padding` and `short-rsa-key` — are
vendored from GitLab SAST rules, which is MIT (Expat) and per-file attributed.
The other twelve are written from the class, after reading semgrep's rules and
bearer's for behaviour without copying their text. Each rule's
`metadata.arniko.source` says which, with the commit. `docs/java-web-pack.md`
records the provenance in full, the fixtures, and what the pack reports on
OWASP Benchmark Java.

That is zero findings on 2,766 files, which is the honest cost of a pack whose
classes that suite does not label.

## The rule and language matrix

[rule-matrix.md](rule-matrix.md) is the generated answer to "what does the
first-party scanner cover, in which language, with how many rules". It is built
from the shipped packs and registries by `scripts/scanner-matrix.ts`; the
machine-readable copy is `benchmark/rule-matrix.json`.
`tests/scanners/rule-matrix.test.ts` runs the generator in check mode and fails
when either artifact disagrees with the packs. The matrix covers the in-process
`arniko-secrets`, `arniko-iac` and `dependencies` scanners, the local SAST rule
packs, and the other in-process scanners that ship no rule pack. It states what
it does not claim: rule presence is not recall parity, secrets rules are
language-agnostic text patterns, dependency matching needs a local advisory
database, and IaC checks cover seven frameworks.

## The opt-in extra pack: `arniko-extra`

`rules/security-extra/` holds clean-room rules for classes the default packs do
not cover in JavaScript and Python: `insecure-tls` (CWE-295) in both languages
and `ssrf-request-url` (CWE-918) in JavaScript. The pack is bundled and offline
but is not in `DEFAULT_RULE_SOURCES`, so the digests pinned by the published
suite results do not move. Name it explicitly to run it:

```bash
ARNIKO_RULES_SOURCES=arniko-extra arniko scan --target .
```

Each rule carries the same `metadata.arniko.limitation` requirement as the
default pack, and `rules/security-extra/fixtures/<class>/` holds the vulnerable,
safe and negative files `tests/scanners/security-extra-rules.test.ts` runs
through the real engine.

## Hardening: deterministic output and the offline benchmark

The in-process scanners (`arniko-secrets`, `arniko-iac`, `dependencies`) sort
findings by tool, file, line, column, rule and id, and attach a stable
`metadata.fingerprint` derived from that identity plus the scanner's own
discriminator (resource address, decode chain, blob id, purl). The IaC adapter's
finding id is deterministic rather than a random UUID, so two runs over the same
tree produce the same finding ids, order and fingerprints.

[offline-benchmark.md](offline-benchmark.md) is the evaluation harness for those
scanners on the pinned synthetic corpus under `benchmark/offline-corpus/`. It
reports explicit expected/caught/TP/FP counts, recall and precision per class
(SAST local rules, secrets, IaC, dependencies). It states its limitations beside
the numbers and verifies the corpus digest. No network call is made: secret
validation is off and the SAST child runs with dead proxies and no version
check. Run it with:

```bash
node --import tsx scripts/offline-benchmark.ts \
  --json benchmark/offline-results.json \
  --report docs/offline-benchmark.md
```

The corpus is synthetic and labelled by this project. Its numbers measure the
built-in scanner pipeline on those labels and are not comparable with an
external suite.

## Opting into an upstream set

Registry sets are opt-in twice: the operator names them, and the operator
accepts their terms by id.

```bash
export ARNIKO_RULES_SOURCES=semgrep-security-audit,semgrep-secrets
export ARNIKO_ACCEPT_RULE_TERMS=semgrep-security-audit,semgrep-secrets
arniko scan --tools opengrep --target .
```

Naming a set without accepting it does not run it, and does not fail silently.
The scan metadata records `excludedRuleSources` with the reason, naming the
variable to set. `ARNIKO_ACCEPT_RULE_TERMS=all` accepts every set the registry
knows. It is one acknowledgement for whichever sets are then named in
`ARNIKO_RULES_SOURCES`, not a blanket flag.

A `p/…` reference that the registry has no entry for is refused rather than
passed through. A source with no recorded licence position is exactly
what this file exists to prevent.

`OPENGREP_RULES` still works and still takes paths, for rules you supply
yourself. They are recorded as `operator-supplied`: usable, unverifiable, and
excluded from a hosted deployment, because Arniko cannot see what a path holds.

## Provenance on every finding

The engine does not record which `--config` produced a result. The adapter
therefore runs one invocation per source and tags what each returns. A finding
carries:

```json
"ruleSource": {
  "id": "arniko-core",
  "origin": "first-party",
  "licence": "Apache-2.0 OR MPL-2.0",
  "redistributable": true,
  "commercialUse": true,
  "ref": "rules/first-party"
}
```

`null` means the scanner applies no rules, and never means unknown. A dependency
scanner reports a package, not a rule. The field appears in the contract
document (`schema/findings-2.schema.json`), in the CLI JSON, and as
`arniko/rule-source` on each SARIF result. A customer's legal review can read it
in whatever tool they already open.

Rule ids are the stable suffix, not the path opengrep prefixes
(`rules.first-party.arniko.command-injection.javascript` →
`arniko.command-injection.javascript`). The same rule therefore has the same id on
every machine, and SARIF alert identity survives an install elsewhere.

### One finding, however many packs claim it

Two packs used to ship one rule id. `arniko.path-traversal.python` was in the
shared pack and in the Python web pack, and a default install runs both. The
adapter reported one match twice, which doubled the count in every format. It also
weighted the risk score twice and made the gate count two findings where the
scanner reported one.

The rule was removed from the Python web pack.
`tests/scanners/rule-ids-unique.test.ts` now holds every shipped pack to a unique
rule id.

A duplicate can still arrive from a source the product does not write. A registry
set ships whatever its authors ship — the pinned `semgrep-rules` declares
`raw-html-format` at two paths — and an operator can point at two directories that
overlap. So the count does not depend on the configuration being clean.

A result is now identified by its tool, its rule id, its file, its line and its
CWE. The pack that reported it is not part of the identity. Where two sources
report one identity, the scan keeps one finding:

```json
"ruleSource": { "id": "arniko-core", … },
"ruleSources": [
  { "id": "arniko-core", … },
  { "id": "arniko-python-web", … }
]
```

`ruleSource` is unchanged and is the first entry: the claimant whose id sorts
first. The record therefore does not depend on which pack ran first. `ruleSources`
is every claimant, sorted by id, and a finding one pack reported has a list of one.
The merged finding keeps the canonical claimant's wording and the strongest
severity any claimant gave it.

A defect two packs disagree about is the defect the more serious one describes.

A source named twice in `ARNIKO_RULES_SOURCES` or `config.rules` runs once. A second
invocation of the same rules costs time and reports every finding it makes a second
time.

Nothing is collapsed that is a second finding. Two files, two lines and two
weaknesses stay apart. Two weaknesses is any pair whose CWE lists share no
identifier, which is why the identity compares the whole list. The shared pack
names `CWE-22` for path traversal, and the Python web pack names `CWE-22` and
`CWE-73`.

Requiring the lists to be equal would leave that pair duplicated.

A pack that reports two matches on one line, while another reports one, is left
alone entirely. Nothing in the report says which of the two the single match is.
Pairing them by the order they arrived would attach one match's provenance to the
other. So every result stays a finding of its own and none claims a merge.

`duplicatesMerged` in the scan result's metadata is what the sources reported
beyond what the scan kept. It is a field of the in-process scan result. No output
format prints it, and the counts a format shows are already the scan's.

ADR-0015 records the decision and the measurement behind it.

## What the packs cover, measured

Against the OWASP Benchmark corpora on 24 November 2026, with `opengrep 2.0.0`.
File-level means the run flagged at least one finding in the file. CWE-matched
means the detection carried the CWE the suite labels the case with. OWASP's score
is `TPR − FPR`.

Both rows are the shipped pack: the two rule sources `arniko scan`
applies when no rule source is named.

| corpus | cases | file-level TPR / FPR | CWE-matched TPR / FPR | score |
| --- | --- | --- | --- | --- |
| OWASP Python 0.1 | 1,230 | 59.3% / 15.8% | 56.6% / 12.2% | 44.4 |
| OWASP Java 1.2 | 2,740 | 68.3% / 18.4% | 61.3% / 8.5% | 52.8 |

Those two are **the product's** numbers. The same suites under the packs you have
to opt into are on each suite's page: [owasp-python](benchmark-owasp-python.md),
[owasp-java](benchmark-owasp-java.md). Each page has one row per rule
configuration, with the digest of what ran and the command that produces it.

The pinned `semgrep-rules@a5ad171` reaches 42.9% / 30.2% on
Python file-level and 15.7% / 9.4% CWE-matched. On Java it reaches 93.9% / 23.5% and
84.6% / 23.2%. With our own packs added beside it, Python is 67.3% / 35.0% and 61.1% /
18.5%, and Java 93.9% / 23.5% and 93.8% / 23.2%. `p/security-audit` reaches 32.3% /
23.4% on Python and 93.4% / 17.7% on Java.

A shipped row is the one to read when
comparing Arniko to something. An opt-in row is a number about somebody else's
rules, and it measures rules you may only run after accepting their licence.

Read that honestly:

- **The Python pack is 3.6 times the detection it had.** The CWE-matched figure
  was 15.7% under the pinned registry directories alone. It is 56.6% under the
  shipped pack, at 12.2% false positives. Five of the corpus's fourteen classes
  had no rule that could produce their CWE at all before the web pack existed.
- **Java moved from a loss to a near-contender.** The shipped pack reaches 61.3%
  CWE-matched, against `p/security-audit` at 83.7% and the pinned registry pack at
  84.6%. It gets there at 8.5% false positives, against their 17-23%. The classes
  still weak are named with their limitations in each rule's metadata and
  tabulated in [java-first-party-recall](java-first-party-recall.md). A digest
  chosen from a properties file is not in the scanned source. A framework helper
  that sanitises before the sink defeats an intrafile engine.
  No OWASP-corpus figure exists for Go, Ruby, PHP, C, C++, Swift, C# or Kotlin:
  those two suites are Java and Python. A rule for another language is written
  from that language's API surface and tested against its own fixtures, which is
  a weaker claim than a score and is stated as such.
- **The crypto pack buys Java recall for nothing.** Java CWE-matched goes 84.6% to
  93.8% with `benchmark/rules/crypto-java.yml` added, at the same 23.2% false
  positives. The only class it changes is the one it is for. It is opt-in and lives
  under `benchmark/`, so a default install does not have it.
- **One rule id means one rule, across every shipped pack.** `arniko.path-traversal.python`
  was declared in both of our Python packs. Two `--config` arguments kept both
  rules and one directory kept one, so the same tree scored 38 findings apart
  depending on how the run was loaded. It now exists once, in
  `rules/first-party/python.yml`, and `tests/scanners/rule-ids-unique.test.ts`
  refuses a duplicate. Every scan prints the packs it loaded with their versions.
  `arniko scan --format json` records them in `ruleSets`, so a figure can be
  cited against the rule set that produced it.
- **The registry pack buys 4.5 points of detection for 6.3 points of false
  positives** on Python: 61.1/18.5 against 56.6/12.2. It is not the default
  because it is not shippable, but an operator who accepts its terms gets that
  trade.
- **The CWE tag comparison is worth 15.7 points of detection on Python.** The same
  descriptor reads 61.1% at `cweTagMode: any` and 45.4% at `first`. A rule
  that declares a neighbouring CWE first counts under `any` and does not
  under `first`. `tests/benchmark/cwe-tags.test.ts` pins the reader that makes the
  packs a suite pins as files readable at all.
- **Interprocedural taint pays for itself on Java and barely on Python.** It is on
  by default and `arniko scan --fast` turns it off. On Java it is 3.7 points of
  detection and 15.4 points fewer false positives, 93.8/23.2 against 90.1/38.6.
  On Python it is 1.4 points of detection for 1.4 points more false positives,
  61.1/18.5 against 59.7/17.1. A taint engine that stops at the first call
  boundary misses the value and misjudges the ones it sees. Java's request
  handling is all call boundaries.
- **Per class, shipped pack, CWE-matched.** Python: hashing 71 of 71, secure cookie
  24 of 24, XXE 8 of 8, deserialisation 13 of 18, weak randomness 56 of 99, XPath
  injection 23 of 51. Path traversal is 22 of 65, and SQL injection is 0 of 5.
  Those five SQL cases bind the value as a driver parameter, so a taint rule
  reports nothing and is right to. Java: weak crypto 130 of 130, path traversal 37
  of 133, hashing 28 of 129, SQL injection 54 of 272, command injection 23 of 126.
- **Where the false positives are.** Both packs report dead-branch cases the
  benchmark proves cannot take the tainted path. They also report guarded cases
  where a value is validated in an `if` and then passed on. A path-insensitive
  taint rule follows the branch anyway. That is where most of the opt-in pack's
  23.2% Java false-positive rate comes from, at a third of the rate for the
  shipped pack.

Every number above is produced by a command on the suite's page over a pinned
corpus. The tables are rendered from the committed result documents in
`benchmark/results/`, never typed by hand. [`benchmarks.md`](benchmarks.md) is the
index: corpus, configuration, command, date and engine version for every figure
this repository publishes.

If you need the registry's breadth and hold the rights to run it, opt in as
above. If you are air-gapped, or you sell a product built on this one, the pack
is what you get, and the first table is what it buys.

## Regressions the pack is tested against

`tests/fixtures/rules/<language>/` holds one planted defect and one corrected
version per class per language — 78 pairs over ten directories.
`tests/scanners/first-party-rules.test.ts` runs the real engine over them and
fails if an unsafe file is missed or a safe one reports. Those cases are the
pack's contract. The OWASP numbers above are the measurement for Java and
Python, and `docs/language-packs-recall.md` is the measurement for the other
six languages.
