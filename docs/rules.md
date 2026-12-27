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

## The opt-in agentic pack: `arniko-agentic`

`rules/agentic/` holds clean-room rules for AI agent and MCP server code, in two
packs: `arniko-agentic-python` and `arniko-agentic-javascript`. Both are bundled
and offline and neither is in `DEFAULT_RULE_SOURCES`, so the digests pinned by
the published suite results do not move. Name the source explicitly to run it:

```bash
ARNIKO_RULES_SOURCES=arniko-agentic arniko scan --target .
```

The pack covers seven classes, each with a Python rule and a JavaScript and
TypeScript rule:

| Class | Weakness | CWE |
| --- | --- | --- |
| `mcp-command-injection` | A tool handler passes a tool argument to a shell | CWE-78 |
| `mcp-ssrf` | A tool handler fetches a URL taken from a tool argument | CWE-918 |
| `mcp-credential-in-response` | A tool handler returns the process environment | CWE-200 |
| `mcp-unsanitized-return` | A tool handler returns a whole file named by the caller | CWE-200 |
| `mcp-hardcoded-config-secret` | An MCP config hardcodes a credential in its environment map | CWE-798 |
| `llm-output-to-exec` | A model response reaches `eval`, `exec` or a shell | CWE-94 |
| `mcp-tool-poisoning` | A tool description carries an instruction aimed at the model | CWE-1427 |

Each rule carries the same `metadata.arniko.limitation` requirement as the
default pack. `rules/agentic/fixtures-python/<class>/` and
`rules/agentic/fixtures-javascript/<class>/` hold the vulnerable, safe and
negative files, and `arniko rules test rules/agentic` passes all 14 rules with
the real engine. `tests/scanners/agentic-rules.test.ts` runs the same harness in
the gate.

## Choosing rules and filtering findings

`arniko scan` takes the rule selection and the finding filters on the command
line. `--rules <ref>` names a rule source: a source id (`arniko-core`,
`arniko-agentic`), a registry reference (`p/secrets`) or a path on disk. It is
repeatable and comma-separated. `--config <path>` names one explicit rule file
or directory and takes precedence over `--rules`; giving both is a usage error.

| Flag | Effect |
| --- | --- |
| `--rules <ref>` | Rule source for the SAST engine. Repeatable |
| `--config <path>` | One explicit rule file or directory |
| `--exclude <glob>` | Leave matching files out of the run. Repeatable |
| `--include <glob>` | Only report findings in matching files. Repeatable |
| `--severity <level>` | Only report findings at or above `critical`, `high`, `medium`, `low` or `info`; `ERROR`, `WARNING` and `INFO` are accepted |
| `--exclude-rule <id>` | Drop findings from a rule id, or from an id ending in `.<id>`. Repeatable |
| `--max-target-bytes <n>` | Skip files larger than this many bytes in the SAST engine |
| `--timeout <seconds>` | Per-engine timeout in seconds |
| `--jobs <n>` | How many scanners run at once (default: 3) |

The same flags work on `arniko ci` and `arniko pre-commit`, where they apply to
both sides of the comparison.

`.arnikoignore` at the target root lists globs to leave out, one per line. `#`
starts a comment, `!` re-includes a path an earlier pattern excluded, a leading
`/` anchors at the target root and a trailing `/` matches a directory and
everything under it. The glob dialect is the one the checks use: `**` crosses
directories, `*` stays inside one segment, and `{a,b}` is one alternation.

The filters run before the contract document is built, so the table, the JSON,
the SARIF, the exit gate and autofix all see the same set. The SAST engine is
also handed the plain exclude patterns so it does not read files nobody asked
about; the post-filter is what makes negation and the in-process scanners agree
with it. A run that removed findings says so in one line naming the filters.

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

**The measured table is withdrawn.** On 22 December 2026 the maintainer withdrew
the table that stood here. It held the shipped pack's Python and Java figures
under both conventions, plus the opt-in figures beside them, measured against the
OWASP Benchmark corpora on 24 November 2026 with `opengrep 2.0.0`. None of those
figures may be quoted, so none of them is printed here.

The OWASP Java 1.2 re-run landed on 24 December 2026: the default-install line
and the pinned upstream-pack line are rows in [benchmarks.md](benchmarks.md). The
OWASP Python 0.1 default-install line was re-run on 24 December 2026 and is a row
there too; the other Python configurations remain the 24 November 2026 record
runs.

The index publishes five figures at the CWE-matched convention: the Python
upstream-pack row, the Python default-install row, the Java default-install row,
the Java upstream-pack row and the Java crypto-pack row.
[benchmarks.md](benchmarks.md) carries their corpus, pack digest, command, date
and engine version.

The rest of this section is what the pack decisions bought, in kind rather than in
rate. A rule that cannot see a value is a design fact and does not move with a
scorer. A rate does, which is why the rates are gone and the reasons stayed.

- **Python moved from a hole to a pack.** Before the web pack existed, five of the
  corpus's fourteen classes had no rule that could produce their CWE at all. The
  shipped Python pack now covers hashing, secure cookie, XXE and weak randomness
  most completely, and path traversal rather less. SQL injection is its weakest
  class, for a reason worth stating. The corpus's SQL cases bind the value as a
  driver parameter, so a taint rule reports nothing and is right to.
- **Java moved from somebody else's number to ours.** The shipped Java pack covers
  weak crypto and hashing fully on that corpus, and is weakest on path traversal
  and SQL injection. The classes still weak are named with their limitations in
  each rule's metadata and described in
  [java-first-party-recall](java-first-party-recall.md). A digest chosen from a
  properties file is not in the scanned source. A framework helper that sanitises
  before the sink defeats an intrafile engine.
  No OWASP-corpus figure exists for Go, Ruby, PHP, C, C++, Swift, C# or Kotlin:
  those two suites are Java and Python. A rule for another language is written
  from that language's API surface and tested against its own fixtures. That is a
  weaker claim than a score, and it is stated as such.
- **The crypto pack is a triage aid, and it is opt-in.** It covers the crypto class
  in `benchmark/rules/crypto-java.yml` and changes nothing outside it. Its figure
  is a row in [benchmarks.md](benchmarks.md), quoted at the CWE-matched convention
  with the pack it ran; nothing gates on it, and a default install does not have
  it.
- **One rule id means one rule, across every shipped pack.** `arniko.path-traversal.python`
  was declared in both of our Python packs. Two `--config` arguments kept both
  rules and one directory kept one, so the same tree scored differently depending
  on how the run was loaded. It now exists once, in
  `rules/first-party/python.yml`, and `tests/scanners/rule-ids-unique.test.ts`
  refuses a duplicate. Every scan prints the packs it loaded with their versions.
  `arniko scan --format json` records them in `ruleSets`, so a figure can be
  cited against the rule set that produced it.
- **The CWE tag comparison changes what counts as a detection.** The same run reads
  differently at `cweTagMode: any` and at `first`. A rule that declares a
  neighbouring CWE first counts under `any` and does not under `first`. The shipped
  reading is `any`, and `tests/benchmark/cwe-tags.test.ts` pins the reader that
  makes the packs a suite pins as files readable at all.
- **Interprocedural taint is on by default, and `arniko scan --fast` turns it
  off.** Java's request handling is all call boundaries, so the engine earns its
  place there; on Python it buys almost nothing and costs false positives. A taint
  engine that stops at the first call boundary misses the value and misjudges the
  ones it sees. That is why the switch is documented rather than hidden in a
  default.
- **Where the false positives are.** Both packs report dead-branch cases the
  benchmark proves cannot take the tainted path. They also report guarded cases
  where a value is validated in an `if` and then passed on. A path-insensitive
  taint rule follows the branch anyway. That is where most of the opt-in pack's
  Java false positives come from, at a fraction of the rate for the shipped pack.

Every figure this repository publishes comes from a command on its suite's page,
over a pinned corpus. It renders from a committed result document in
`benchmark/results/`, and [`benchmarks.md`](benchmarks.md) indexes it with its
corpus, configuration, command, date and engine version. A figure that was
withdrawn has no page, no row and no index, on purpose.

If you need the registry's breadth and hold the rights to run it, opt in as
above. If you are air-gapped, or you sell a product built on this one, the pack
is what you get, and the first table is what it buys.

## Regressions the pack is tested against

`tests/fixtures/rules/<language>/` holds one planted defect and one corrected
version per class per language — 78 pairs over ten directories.
`tests/scanners/first-party-rules.test.ts` runs the real engine over them and
fails if an unsafe file is missed or a safe one reports. Those cases are the
pack's contract. The OWASP Java 1.2 measurement is a committed re-run (24 December
2026), and so is the OWASP Python 0.1 default-install line; the other Python
configurations remain withdrawn pending a re-run. The classes each pack covers are stated above, the Java limitations are
tabulated in `docs/java-first-party-recall.md`, and `docs/language-packs-recall.md`
holds the fixture coverage for the other six languages.

## Rule help anchors

Every SARIF rule carries a `helpUri`. CWE rules link to cwe.mitre.org.
Other rules link to this page using the anchor below.
The anchor is the rule id lowercased, with non-alphanumeric runs turned into underscores.

<a id="arniko_secret_slack_signing_secret"></a>
<a id="arniko_secret_stripe_webhook_secret"></a>
<a id="arniko_ssrf_request_url_javascript"></a>
<a id="rule"></a>
<a id="arniko_arm_acr_admin_user"></a>
<a id="arniko_arm_acr_public_network"></a>
<a id="arniko_arm_keyvault_network_acl"></a>
<a id="arniko_arm_keyvault_purge_protection"></a>
<a id="arniko_arm_keyvault_soft_delete"></a>
<a id="arniko_arm_nsg_rdp_from_internet"></a>
<a id="arniko_arm_nsg_ssh_from_internet"></a>
<a id="arniko_arm_sql_public_network"></a>
<a id="arniko_arm_storage_https_only"></a>
<a id="arniko_arm_storage_min_tls"></a>
<a id="arniko_arm_storage_network_default_deny"></a>
<a id="arniko_arm_storage_public_blob"></a>
<a id="arniko_arm_storage_shared_key"></a>
<a id="arniko_arm_web_https_only"></a>
<a id="arniko_azure_rbac_delegated_assignment"></a>
<a id="arniko_azure_rbac_owner_at_subscription"></a>
<a id="arniko_azure_rbac_tenant_root_scope"></a>
<a id="arniko_azure_rbac_user_access_admin"></a>
<a id="arniko_azure_rbac_wildcard_without_exclusion"></a>
<a id="arniko_buffer_overflow_c"></a>
<a id="arniko_cfn_alb_listener_https"></a>
<a id="arniko_cfn_alb_listener_tls12"></a>
<a id="arniko_cfn_alb_not_internet_facing"></a>
<a id="arniko_cfn_apigw_access_log"></a>
<a id="arniko_cfn_apigw_caching"></a>
<a id="arniko_cfn_apigw_xray"></a>
<a id="arniko_cfn_cloudfront_origin_https"></a>
<a id="arniko_cfn_cloudfront_tls12"></a>
<a id="arniko_cfn_cloudfront_viewer_https"></a>
<a id="arniko_cfn_cloudfront_waf"></a>
<a id="arniko_cfn_cloudtrail_kms"></a>
<a id="arniko_cfn_cloudtrail_log_validation"></a>
<a id="arniko_cfn_cloudtrail_multi_region"></a>
<a id="arniko_cfn_dynamodb_kms"></a>
<a id="arniko_cfn_dynamodb_pitr"></a>
<a id="arniko_cfn_ebs_encrypted"></a>
<a id="arniko_cfn_ec2_instance_ebs_encrypted"></a>
<a id="arniko_cfn_ec2_instance_imdsv2"></a>
<a id="arniko_cfn_ec2_instance_no_public_ip"></a>
<a id="arniko_cfn_ecs_efs_transit_encryption"></a>
<a id="arniko_cfn_efs_encrypted"></a>
<a id="arniko_cfn_eks_secrets_encryption"></a>
<a id="arniko_cfn_elasticache_at_rest"></a>
<a id="arniko_cfn_elasticache_transit"></a>
<a id="arniko_cfn_iam_policy_not_on_user"></a>
<a id="arniko_cfn_iam_role_trust_principal"></a>
<a id="arniko_cfn_iam_wildcard_action"></a>
<a id="arniko_cfn_kms_rotation"></a>
<a id="arniko_cfn_lambda_dlq"></a>
<a id="arniko_cfn_lambda_env_kms"></a>
<a id="arniko_cfn_lambda_vpc"></a>
<a id="arniko_cfn_launch_config_ebs_encrypted"></a>
<a id="arniko_cfn_launch_template_imdsv2"></a>
<a id="arniko_cfn_log_group_kms"></a>
<a id="arniko_cfn_log_group_retention"></a>
<a id="arniko_cfn_nacl_egress_all_traffic"></a>
<a id="arniko_cfn_nacl_ingress_all_traffic"></a>
<a id="arniko_cfn_opensearch_audit_log"></a>
<a id="arniko_cfn_rds_encrypted"></a>
<a id="arniko_cfn_rds_public"></a>
<a id="arniko_cfn_redshift_encrypted"></a>
<a id="arniko_cfn_redshift_not_public"></a>
<a id="arniko_cfn_s3_block_public"></a>
<a id="arniko_cfn_s3_encryption"></a>
<a id="arniko_cfn_s3_public_acl"></a>
<a id="arniko_cfn_s3_versioning"></a>
<a id="arniko_cfn_secret_kms"></a>
<a id="arniko_cfn_sg_open_http"></a>
<a id="arniko_cfn_sg_open_rdp"></a>
<a id="arniko_cfn_sg_open_ssh"></a>
<a id="arniko_cfn_sg_open_to_world"></a>
<a id="arniko_cfn_sns_encrypted"></a>
<a id="arniko_cfn_sqs_encrypted"></a>
<a id="arniko_cfn_waf_known_bad_inputs"></a>
<a id="arniko_code_injection_php"></a>
<a id="arniko_code_injection_python"></a>
<a id="arniko_code_injection_ruby"></a>
<a id="arniko_command_injection_c"></a>
<a id="arniko_command_injection_csharp"></a>
<a id="arniko_command_injection_go"></a>
<a id="arniko_command_injection_java"></a>
<a id="arniko_command_injection_javascript"></a>
<a id="arniko_command_injection_kotlin"></a>
<a id="arniko_command_injection_php"></a>
<a id="arniko_command_injection_python"></a>
<a id="arniko_command_injection_ruby"></a>
<a id="arniko_command_injection_scala"></a>
<a id="arniko_command_injection_swift"></a>
<a id="arniko_constant_gcm_nonce_java"></a>
<a id="arniko_csrf_disabled_java"></a>
<a id="arniko_deserialization_c"></a>
<a id="arniko_deserialization_csharp"></a>
<a id="arniko_deserialization_go"></a>
<a id="arniko_deserialization_java"></a>
<a id="arniko_deserialization_javascript"></a>
<a id="arniko_deserialization_kotlin"></a>
<a id="arniko_deserialization_php"></a>
<a id="arniko_deserialization_python"></a>
<a id="arniko_deserialization_ruby"></a>
<a id="arniko_deserialization_scala"></a>
<a id="arniko_deserialization_swift"></a>
<a id="arniko_docker_base_image_tagged"></a>
<a id="arniko_docker_from_alias_unique"></a>
<a id="arniko_docker_healthcheck"></a>
<a id="arniko_docker_last_user_not_root"></a>
<a id="arniko_docker_no_add"></a>
<a id="arniko_docker_no_apt"></a>
<a id="arniko_docker_no_apt_upgrade"></a>
<a id="arniko_docker_no_curl_pipe_shell"></a>
<a id="arniko_docker_no_lone_update"></a>
<a id="arniko_docker_no_maintainer"></a>
<a id="arniko_docker_no_secret_literal"></a>
<a id="arniko_docker_no_ssh_exposed"></a>
<a id="arniko_docker_no_sudo"></a>
<a id="arniko_docker_no_world_writable"></a>
<a id="arniko_docker_user_declared"></a>
<a id="arniko_docker_workdir_absolute"></a>
<a id="arniko_documentbuilder_xxe_java"></a>
<a id="arniko_file_inclusion_php"></a>
<a id="arniko_format_string_c"></a>
<a id="arniko_gcp_bucket_cmek"></a>
<a id="arniko_gcp_bucket_public_prevention"></a>
<a id="arniko_gcp_bucket_uniform_access"></a>
<a id="arniko_gcp_bucket_versioning"></a>
<a id="arniko_gcp_firewall_all_ports_world"></a>
<a id="arniko_gcp_firewall_rdp_world"></a>
<a id="arniko_gcp_firewall_ssh_world"></a>
<a id="arniko_gcp_gke_network_policy"></a>
<a id="arniko_gcp_gke_private_nodes"></a>
<a id="arniko_gcp_iam_primitive_role"></a>
<a id="arniko_gcp_iam_public_member"></a>
<a id="arniko_gcp_iam_sa_impersonation"></a>
<a id="arniko_gcp_instance_external_ip"></a>
<a id="arniko_gcp_instance_shielded_boot"></a>
<a id="arniko_gcp_kms_rotation"></a>
<a id="arniko_gcp_sql_public_ip"></a>
<a id="arniko_gcp_sql_require_tls"></a>
<a id="arniko_gcp_sql_world_authorized_network"></a>
<a id="arniko_hardcoded_credentials_aws_key_javascript"></a>
<a id="arniko_hardcoded_credentials_c"></a>
<a id="arniko_hardcoded_credentials_csharp"></a>
<a id="arniko_hardcoded_credentials_go"></a>
<a id="arniko_hardcoded_credentials_java"></a>
<a id="arniko_hardcoded_credentials_javascript"></a>
<a id="arniko_hardcoded_credentials_kotlin"></a>
<a id="arniko_hardcoded_credentials_php"></a>
<a id="arniko_hardcoded_credentials_python"></a>
<a id="arniko_hardcoded_credentials_ruby"></a>
<a id="arniko_hardcoded_credentials_scala"></a>
<a id="arniko_hardcoded_credentials_swift"></a>
<a id="arniko_hardcoded_crypto_key_java"></a>
<a id="arniko_iam_admin_allow_all"></a>
<a id="arniko_iam_full_action_wildcard"></a>
<a id="arniko_iam_not_action"></a>
<a id="arniko_iam_not_principal"></a>
<a id="arniko_iam_public_principal"></a>
<a id="arniko_iam_service_wildcard_all_resources"></a>
<a id="arniko_iam_statement_effect_declared"></a>
<a id="arniko_iam_trust_without_condition"></a>
<a id="arniko_insecure_cookie_java"></a>
<a id="arniko_insecure_cookie_python"></a>
<a id="arniko_insecure_randomness_python"></a>
<a id="arniko_insecure_tls_go"></a>
<a id="arniko_insecure_tls_kotlin"></a>
<a id="arniko_insecure_tls_python"></a>
<a id="arniko_insecure_tls_javascript"></a>
<a id="arniko_jwt_hardcoded_secret_java"></a>
<a id="arniko_jwt_none_algorithm_java"></a>
<a id="arniko_jwt_unverified_parse_java"></a>
<a id="arniko_k8s_added_capabilities"></a>
<a id="arniko_k8s_automount_token"></a>
<a id="arniko_k8s_binding_anonymous"></a>
<a id="arniko_k8s_binding_authenticated"></a>
<a id="arniko_k8s_binding_cluster_admin"></a>
<a id="arniko_k8s_binding_creation"></a>
<a id="arniko_k8s_binding_system_masters"></a>
<a id="arniko_k8s_binding_wildcard_subject"></a>
<a id="arniko_k8s_certificate_signing_approval"></a>
<a id="arniko_k8s_cluster_critical_priority"></a>
<a id="arniko_k8s_clusterrole_aggregation"></a>
<a id="arniko_k8s_container_proc_mount_unmasked"></a>
<a id="arniko_k8s_container_run_as_non_root_disabled"></a>
<a id="arniko_k8s_container_run_as_root"></a>
<a id="arniko_k8s_container_seccomp_unconfined"></a>
<a id="arniko_k8s_container_security_context"></a>
<a id="arniko_k8s_cpu_requests"></a>
<a id="arniko_k8s_cronjob_concurrency"></a>
<a id="arniko_k8s_dashboard_deployed"></a>
<a id="arniko_k8s_default_namespace"></a>
<a id="arniko_k8s_default_service_account_object"></a>
<a id="arniko_k8s_default_service_account_subject"></a>
<a id="arniko_k8s_docker_socket"></a>
<a id="arniko_k8s_drop_capabilities"></a>
<a id="arniko_k8s_env_credential_literal"></a>
<a id="arniko_k8s_escalation_verbs"></a>
<a id="arniko_k8s_git_sync"></a>
<a id="arniko_k8s_high_uid"></a>
<a id="arniko_k8s_host_ipc"></a>
<a id="arniko_k8s_host_network"></a>
<a id="arniko_k8s_host_pid"></a>
<a id="arniko_k8s_host_port"></a>
<a id="arniko_k8s_hostpath_volume"></a>
<a id="arniko_k8s_image_digest"></a>
<a id="arniko_k8s_image_latest"></a>
<a id="arniko_k8s_image_pull_policy"></a>
<a id="arniko_k8s_impersonation"></a>
<a id="arniko_k8s_ingress_no_tls"></a>
<a id="arniko_k8s_ingress_tls_without_secret"></a>
<a id="arniko_k8s_ingress_wildcard_host"></a>
<a id="arniko_k8s_init_container_privileged"></a>
<a id="arniko_k8s_init_container_read_only_root"></a>
<a id="arniko_k8s_init_container_root"></a>
<a id="arniko_k8s_job_run_time_limit"></a>
<a id="arniko_k8s_job_ttl"></a>
<a id="arniko_k8s_liveness_probe"></a>
<a id="arniko_k8s_loadbalancer_service"></a>
<a id="arniko_k8s_memory_limits"></a>
<a id="arniko_k8s_memory_requests"></a>
<a id="arniko_k8s_network_policy_all_namespaces"></a>
<a id="arniko_k8s_network_policy_allow_all_egress"></a>
<a id="arniko_k8s_network_policy_allow_all_ingress"></a>
<a id="arniko_k8s_network_policy_egress_type"></a>
<a id="arniko_k8s_network_policy_open_ipblock"></a>
<a id="arniko_k8s_pod_default_service_account"></a>
<a id="arniko_k8s_pod_exec_access"></a>
<a id="arniko_k8s_pod_security_context"></a>
<a id="arniko_k8s_privilege_escalation"></a>
<a id="arniko_k8s_privileged_container"></a>
<a id="arniko_k8s_read_only_root"></a>
<a id="arniko_k8s_readiness_probe"></a>
<a id="arniko_k8s_resource_limits"></a>
<a id="arniko_k8s_role_grants_nodes"></a>
<a id="arniko_k8s_run_as_non_root"></a>
<a id="arniko_k8s_seccomp_profile"></a>
<a id="arniko_k8s_secret_env_vars"></a>
<a id="arniko_k8s_secret_string_data"></a>
<a id="arniko_k8s_secret_volume_mode"></a>
<a id="arniko_k8s_secrets_access"></a>
<a id="arniko_k8s_service_account_automount"></a>
<a id="arniko_k8s_service_account_static_token"></a>
<a id="arniko_k8s_service_external_ips"></a>
<a id="arniko_k8s_service_external_name"></a>
<a id="arniko_k8s_service_nodeport"></a>
<a id="arniko_k8s_service_status_write"></a>
<a id="arniko_k8s_share_process_namespace"></a>
<a id="arniko_k8s_sys_admin_capability"></a>
<a id="arniko_k8s_tiller_accessible"></a>
<a id="arniko_k8s_tiller_deployed"></a>
<a id="arniko_k8s_tiller_service"></a>
<a id="arniko_k8s_toleration_unrestricted"></a>
<a id="arniko_k8s_unsafe_sysctl"></a>
<a id="arniko_k8s_webhook_configuration_access"></a>
<a id="arniko_k8s_wildcard_role"></a>
<a id="arniko_ldap_injection_java"></a>
<a id="arniko_ldap_injection_python"></a>
<a id="arniko_mass_assignment_ruby"></a>
<a id="arniko_null_cipher_java"></a>
<a id="arniko_open_redirect_python"></a>
<a id="arniko_path_traversal_c"></a>
<a id="arniko_path_traversal_csharp"></a>
<a id="arniko_path_traversal_go"></a>
<a id="arniko_path_traversal_java"></a>
<a id="arniko_path_traversal_javascript"></a>
<a id="arniko_path_traversal_kotlin"></a>
<a id="arniko_path_traversal_php"></a>
<a id="arniko_path_traversal_python"></a>
<a id="arniko_path_traversal_ruby"></a>
<a id="arniko_path_traversal_scala"></a>
<a id="arniko_path_traversal_swift"></a>
<a id="arniko_permit_all_requests_java"></a>
<a id="arniko_probe_aws_access_analyzer"></a>
<a id="arniko_probe_aws_cloudtrail_all_regions"></a>
<a id="arniko_probe_aws_config_recorder"></a>
<a id="arniko_probe_aws_credential_age"></a>
<a id="arniko_probe_aws_ec2_imdsv2"></a>
<a id="arniko_probe_aws_ec2_public_ip"></a>
<a id="arniko_probe_aws_guardduty_enabled"></a>
<a id="arniko_probe_aws_kms_untracked_keys"></a>
<a id="arniko_probe_aws_password_policy"></a>
<a id="arniko_probe_aws_root_access_key"></a>
<a id="arniko_probe_aws_root_mfa"></a>
<a id="arniko_probe_aws_s3_account_public_access"></a>
<a id="arniko_probe_aws_s3_effective_public"></a>
<a id="arniko_probe_aws_s3_mfa_delete"></a>
<a id="arniko_probe_aws_security_hub_enabled"></a>
<a id="arniko_probe_azure_activity_log_alerts"></a>
<a id="arniko_probe_azure_blob_public_access"></a>
<a id="arniko_probe_azure_defender_plans"></a>
<a id="arniko_probe_azure_diagnostic_settings"></a>
<a id="arniko_probe_azure_key_vault_purge_protection"></a>
<a id="arniko_probe_gcp_audit_logs"></a>
<a id="arniko_probe_gcp_default_network"></a>
<a id="arniko_probe_gcp_default_sa_grants"></a>
<a id="arniko_probe_gcp_flow_logs"></a>
<a id="arniko_probe_gcp_kms_rotation"></a>
<a id="arniko_probe_gcp_oslogin"></a>
<a id="arniko_reflected_xss_python"></a>
<a id="arniko_rsa_no_padding_java"></a>
<a id="arniko_saxparser_xxe_java"></a>
<a id="arniko_secret_adyen_api_key"></a>
<a id="arniko_secret_airtable_token"></a>
<a id="arniko_secret_aiven_token"></a>
<a id="arniko_secret_akamai_access_token"></a>
<a id="arniko_secret_algolia_admin_key"></a>
<a id="arniko_secret_alibaba_access_key_id"></a>
<a id="arniko_secret_anthropic_key"></a>
<a id="arniko_secret_anyscale_key"></a>
<a id="arniko_secret_asana_token"></a>
<a id="arniko_secret_atlassian_api_token"></a>
<a id="arniko_secret_auth0_client_secret"></a>
<a id="arniko_secret_aws_access_key_id"></a>
<a id="arniko_secret_aws_secret_access_key"></a>
<a id="arniko_secret_axiom_token"></a>
<a id="arniko_secret_azure_client_secret"></a>
<a id="arniko_secret_azure_devops_token"></a>
<a id="arniko_secret_azure_openai_key"></a>
<a id="arniko_secret_azure_sas_token"></a>
<a id="arniko_secret_azure_storage_connection_string"></a>
<a id="arniko_secret_azure_storage_key"></a>
<a id="arniko_secret_backblaze_key_id"></a>
<a id="arniko_secret_basic_auth_url_password"></a>
<a id="arniko_secret_betterstack_token"></a>
<a id="arniko_secret_bitbucket_app_password"></a>
<a id="arniko_secret_braintree_access_token"></a>
<a id="arniko_secret_brevo_key"></a>
<a id="arniko_secret_buddy_token"></a>
<a id="arniko_secret_bugsnag_key"></a>
<a id="arniko_secret_buildkite_token"></a>
<a id="arniko_secret_bunny_key"></a>
<a id="arniko_secret_cerebras_key"></a>
<a id="arniko_secret_checkout_secret_key"></a>
<a id="arniko_secret_circleci_token"></a>
<a id="arniko_secret_clickhouse_key"></a>
<a id="arniko_secret_clickup_token"></a>
<a id="arniko_secret_cloudflare_api_token"></a>
<a id="arniko_secret_cloudflare_global_api_key"></a>
<a id="arniko_secret_cloudinary_url"></a>
<a id="arniko_secret_codecov_token"></a>
<a id="arniko_secret_codefresh_token"></a>
<a id="arniko_secret_cohere_key"></a>
<a id="arniko_secret_confluent_cloud_key"></a>
<a id="arniko_secret_contentful_token"></a>
<a id="arniko_secret_crates_io_token"></a>
<a id="arniko_secret_database_uri_password"></a>
<a id="arniko_secret_databricks_token"></a>
<a id="arniko_secret_datadog_api_key"></a>
<a id="arniko_secret_datadog_app_key"></a>
<a id="arniko_secret_datocms_token"></a>
<a id="arniko_secret_deepgram_key"></a>
<a id="arniko_secret_digitalocean_token"></a>
<a id="arniko_secret_discord_bot_token"></a>
<a id="arniko_secret_discord_client_secret"></a>
<a id="arniko_secret_discord_webhook"></a>
<a id="arniko_secret_docker_config_auth"></a>
<a id="arniko_secret_dockerhub_token"></a>
<a id="arniko_secret_doppler_token"></a>
<a id="arniko_secret_dropbox_app_secret"></a>
<a id="arniko_secret_dropbox_token"></a>
<a id="arniko_secret_elastic_api_key"></a>
<a id="arniko_secret_elevenlabs_key"></a>
<a id="arniko_secret_exoscale_api_key"></a>
<a id="arniko_secret_facebook_app_secret"></a>
<a id="arniko_secret_fal_key"></a>
<a id="arniko_secret_fastly_token"></a>
<a id="arniko_secret_fauna_key"></a>
<a id="arniko_secret_figma_token"></a>
<a id="arniko_secret_firebase_cloud_messaging_key"></a>
<a id="arniko_secret_fireworks_key"></a>
<a id="arniko_secret_flutterwave_secret_key"></a>
<a id="arniko_secret_fly_io_token"></a>
<a id="arniko_secret_gcp_api_key"></a>
<a id="arniko_secret_gcp_oauth_access_token"></a>
<a id="arniko_secret_gcp_oauth_client_secret"></a>
<a id="arniko_secret_gcp_oauth_refresh_token"></a>
<a id="arniko_secret_gcp_service_account_key"></a>
<a id="arniko_secret_github_app_client_secret"></a>
<a id="arniko_secret_github_fine_grained_token"></a>
<a id="arniko_secret_github_app_client_secret"></a>
<a id="arniko_secret_github_token"></a>
<a id="arniko_secret_gitlab_deploy_token"></a>
<a id="arniko_secret_gitlab_oauth_token"></a>
<a id="arniko_secret_gitlab_pipeline_token"></a>
<a id="arniko_secret_gitlab_runner_token"></a>
<a id="arniko_secret_gitlab_token"></a>
<a id="arniko_secret_gocardless_token"></a>
<a id="arniko_secret_google_chat_webhook"></a>
<a id="arniko_secret_grafana_token"></a>
<a id="arniko_secret_groq_key"></a>
<a id="arniko_secret_hashicorp_vault_token"></a>
<a id="arniko_secret_heroku_api_key"></a>
<a id="arniko_secret_hetzner_token"></a>
<a id="arniko_secret_honeycomb_key"></a>
<a id="arniko_secret_hubspot_token"></a>
<a id="arniko_secret_huggingface_token"></a>
<a id="arniko_secret_imgix_key"></a>
<a id="arniko_secret_influxdb_token"></a>
<a id="arniko_secret_jdbc_password"></a>
<a id="arniko_secret_jenkins_api_token"></a>
<a id="arniko_secret_jfrog_access_token"></a>
<a id="arniko_secret_jwt"></a>
<a id="arniko_secret_klaviyo_private_key"></a>
<a id="arniko_secret_langsmith_key"></a>
<a id="arniko_secret_launchdarkly_api_key"></a>
<a id="arniko_secret_linear_key"></a>
<a id="arniko_secret_linkedin_client_secret"></a>
<a id="arniko_secret_linode_token"></a>
<a id="arniko_secret_mailchimp_key"></a>
<a id="arniko_secret_mailersend_token"></a>
<a id="arniko_secret_mailgun_key"></a>
<a id="arniko_secret_mailtrap_token"></a>
<a id="arniko_secret_mandrill_key"></a>
<a id="arniko_secret_mapbox_secret_token"></a>
<a id="arniko_secret_meilisearch_key"></a>
<a id="arniko_secret_mistral_key"></a>
<a id="arniko_secret_mollie_api_key"></a>
<a id="arniko_secret_mongodb_atlas_key"></a>
<a id="arniko_secret_neon_api_key"></a>
<a id="arniko_secret_netlify_token"></a>
<a id="arniko_secret_newrelic_license_key"></a>
<a id="arniko_secret_newrelic_user_key"></a>
<a id="arniko_secret_ngrok_authtoken"></a>
<a id="arniko_secret_notion_token"></a>
<a id="arniko_secret_npm_token"></a>
<a id="arniko_secret_npmrc_auth_token"></a>
<a id="arniko_secret_nuget_key"></a>
<a id="arniko_secret_nvidia_nim_key"></a>
<a id="arniko_secret_octopus_deploy_key"></a>
<a id="arniko_secret_onepassword_service_token"></a>
<a id="arniko_secret_openai_admin_key"></a>
<a id="arniko_secret_openai_key"></a>
<a id="arniko_secret_openrouter_key"></a>
<a id="arniko_secret_opsgenie_key"></a>
<a id="arniko_secret_pagerduty_token"></a>
<a id="arniko_secret_papertrail_token"></a>
<a id="arniko_secret_perplexity_key"></a>
<a id="arniko_secret_pinecone_key"></a>
<a id="arniko_secret_plaid_secret_key"></a>
<a id="arniko_secret_planetscale_token"></a>
<a id="arniko_secret_posthog_api_key"></a>
<a id="arniko_secret_postman_api_key"></a>
<a id="arniko_secret_postmark_token"></a>
<a id="arniko_secret_private_key_block"></a>
<a id="arniko_secret_pulumi_access_token"></a>
<a id="arniko_secret_pusher_key"></a>
<a id="arniko_secret_pushover_token"></a>
<a id="arniko_secret_pypi_token"></a>
<a id="arniko_secret_railway_token"></a>
<a id="arniko_secret_rapidapi_key"></a>
<a id="arniko_secret_reddit_client_secret"></a>
<a id="arniko_secret_redis_cloud_key"></a>
<a id="arniko_secret_render_api_key"></a>
<a id="arniko_secret_replicate_token"></a>
<a id="arniko_secret_resend_key"></a>
<a id="arniko_secret_rollbar_token"></a>
<a id="arniko_secret_rubygems_token"></a>
<a id="arniko_secret_sanity_token"></a>
<a id="arniko_secret_scaleway_secret_key"></a>
<a id="arniko_secret_semaphore_token"></a>
<a id="arniko_secret_sendgrid_key"></a>
<a id="arniko_secret_sentry_auth_token"></a>
<a id="arniko_secret_shodan_key"></a>
<a id="arniko_secret_shopify_token"></a>
<a id="arniko_secret_singlestore_key"></a>
<a id="arniko_secret_slack_app_token"></a>
<a id="arniko_secret_slack_refresh_token"></a>
<a id="arniko_secret_slack_token"></a>
<a id="arniko_secret_slack_webhook"></a>
<a id="arniko_secret_snyk_token"></a>
<a id="arniko_secret_sonarqube_token"></a>
<a id="arniko_secret_sparkpost_key"></a>
<a id="arniko_secret_splunk_token"></a>
<a id="arniko_secret_square_access_token"></a>
<a id="arniko_secret_statsig_key"></a>
<a id="arniko_secret_storyblok_token"></a>
<a id="arniko_secret_stripe_secret_key"></a>
<a id="arniko_secret_sumologic_key"></a>
<a id="arniko_secret_sumup_key"></a>
<a id="arniko_secret_supabase_service_key"></a>
<a id="arniko_secret_tailscale_auth_key"></a>
<a id="arniko_secret_teams_webhook"></a>
<a id="arniko_secret_telegram_bot_token"></a>
<a id="arniko_secret_tencent_cloud_key"></a>
<a id="arniko_secret_terraform_cloud_token"></a>
<a id="arniko_secret_together_key"></a>
<a id="arniko_secret_travis_token"></a>
<a id="arniko_secret_trello_key"></a>
<a id="arniko_secret_twilio_api_key"></a>
<a id="arniko_secret_twilio_auth_token"></a>
<a id="arniko_secret_twitter_api_secret"></a>
<a id="arniko_secret_upstash_token"></a>
<a id="arniko_secret_vercel_token"></a>
<a id="arniko_secret_virustotal_key"></a>
<a id="arniko_secret_voyage_key"></a>
<a id="arniko_secret_vultr_api_key"></a>
<a id="arniko_secret_wasabi_access_key"></a>
<a id="arniko_secret_weights_biases_key"></a>
<a id="arniko_secret_woocommerce_key"></a>
<a id="arniko_secret_workos_key"></a>
<a id="arniko_secret_xai_key"></a>
<a id="arniko_secret_yandex_cloud_key"></a>
<a id="arniko_secret_zendesk_token"></a>
<a id="arniko_security_ignored_java"></a>
<a id="arniko_short_rsa_key_java"></a>
<a id="arniko_sql_injection_c"></a>
<a id="arniko_sql_injection_csharp"></a>
<a id="arniko_sql_injection_go"></a>
<a id="arniko_sql_injection_java"></a>
<a id="arniko_sql_injection_javascript"></a>
<a id="arniko_sql_injection_kotlin"></a>
<a id="arniko_sql_injection_php"></a>
<a id="arniko_sql_injection_python"></a>
<a id="arniko_sql_injection_ruby"></a>
<a id="arniko_sql_injection_scala"></a>
<a id="arniko_sql_injection_swift"></a>
<a id="arniko_ssrf_request_url_java"></a>
<a id="arniko_template_injection_go"></a>
<a id="arniko_tf_apigw_access_logging"></a>
<a id="arniko_tf_apigw_deployment_create_first"></a>
<a id="arniko_tf_apigw_method_auth"></a>
<a id="arniko_tf_apigw_method_settings_cache"></a>
<a id="arniko_tf_apigw_method_settings_data_trace"></a>
<a id="arniko_tf_apigw_v2_route_auth"></a>
<a id="arniko_tf_apigw_xray"></a>
<a id="arniko_tf_asg_elb_health_check"></a>
<a id="arniko_tf_asg_launch_template"></a>
<a id="arniko_tf_athena_database_encrypted"></a>
<a id="arniko_tf_athena_workgroup_override"></a>
<a id="arniko_tf_azure_acr_admin_disabled"></a>
<a id="arniko_tf_azure_acr_content_trust"></a>
<a id="arniko_tf_azure_aks_authorized_ip_ranges"></a>
<a id="arniko_tf_azure_aks_network_policy"></a>
<a id="arniko_tf_azure_aks_private_cluster"></a>
<a id="arniko_tf_azure_aks_rbac"></a>
<a id="arniko_tf_azure_app_gateway_waf"></a>
<a id="arniko_tf_azure_app_service_client_cert"></a>
<a id="arniko_tf_azure_app_service_https_only"></a>
<a id="arniko_tf_azure_app_service_tls"></a>
<a id="arniko_tf_azure_diagnostic_setting_destination"></a>
<a id="arniko_tf_azure_function_app_https_only"></a>
<a id="arniko_tf_azure_keyvault_network_acl"></a>
<a id="arniko_tf_azure_keyvault_purge_protection"></a>
<a id="arniko_tf_azure_keyvault_soft_delete"></a>
<a id="arniko_tf_azure_log_analytics_public_query"></a>
<a id="arniko_tf_azure_managed_disk_public_network"></a>
<a id="arniko_tf_azure_mssql_database_tde"></a>
<a id="arniko_tf_azure_mssql_public_network"></a>
<a id="arniko_tf_azure_mssql_tls"></a>
<a id="arniko_tf_azure_mysql_ssl"></a>
<a id="arniko_tf_azure_nsg_rdp_from_internet"></a>
<a id="arniko_tf_azure_nsg_ssh_from_internet"></a>
<a id="arniko_tf_azure_postgres_public_network"></a>
<a id="arniko_tf_azure_postgres_threat_detection"></a>
<a id="arniko_tf_azure_postgres_tls"></a>
<a id="arniko_tf_azure_public_ip_basic_sku"></a>
<a id="arniko_tf_azure_redis_non_ssl_port"></a>
<a id="arniko_tf_azure_redis_tls"></a>
<a id="arniko_tf_azure_role_assignment_owner_subscription"></a>
<a id="arniko_tf_azure_sql_threat_detection"></a>
<a id="arniko_tf_azure_storage_container_private"></a>
<a id="arniko_tf_azure_storage_https"></a>
<a id="arniko_tf_azure_storage_infra_encryption"></a>
<a id="arniko_tf_azure_storage_network_default_deny"></a>
<a id="arniko_tf_azure_storage_public_access"></a>
<a id="arniko_tf_azure_storage_shared_key"></a>
<a id="arniko_tf_azure_storage_tls"></a>
<a id="arniko_tf_azure_vm_encryption_at_host"></a>
<a id="arniko_tf_azure_vm_password_auth"></a>
<a id="arniko_tf_backup_vault_cmk"></a>
<a id="arniko_tf_cloudfront_access_logging"></a>
<a id="arniko_tf_cloudfront_response_headers"></a>
<a id="arniko_tf_cloudfront_root_object"></a>
<a id="arniko_tf_cloudfront_tls_version"></a>
<a id="arniko_tf_cloudfront_viewer_protocol"></a>
<a id="arniko_tf_cloudfront_waf"></a>
<a id="arniko_tf_cloudtrail_kms"></a>
<a id="arniko_tf_cloudtrail_log_validation"></a>
<a id="arniko_tf_cloudtrail_multi_region"></a>
<a id="arniko_tf_config_records_all_resources"></a>
<a id="arniko_tf_dms_endpoint_cmk"></a>
<a id="arniko_tf_dms_endpoint_ssl"></a>
<a id="arniko_tf_dms_private"></a>
<a id="arniko_tf_docdb_cmk"></a>
<a id="arniko_tf_docdb_encrypted"></a>
<a id="arniko_tf_dynamodb_cmk"></a>
<a id="arniko_tf_dynamodb_encrypted"></a>
<a id="arniko_tf_dynamodb_replica_cmk"></a>
<a id="arniko_tf_ebs_default_encryption"></a>
<a id="arniko_tf_ebs_encrypted"></a>
<a id="arniko_tf_ebs_volume_cmk"></a>
<a id="arniko_tf_ec2_detailed_monitoring"></a>
<a id="arniko_tf_ec2_iam_instance_profile"></a>
<a id="arniko_tf_ec2_imdsv2_required"></a>
<a id="arniko_tf_ec2_no_public_ip"></a>
<a id="arniko_tf_ec2_root_volume_encrypted"></a>
<a id="arniko_tf_ec2_user_data_secrets"></a>
<a id="arniko_tf_ecr_immutable_tags"></a>
<a id="arniko_tf_ecr_scan_on_push"></a>
<a id="arniko_tf_ecs_container_insights"></a>
<a id="arniko_tf_ecs_container_not_privileged"></a>
<a id="arniko_tf_ecs_exec_logging"></a>
<a id="arniko_tf_ecs_no_host_pid"></a>
<a id="arniko_tf_ecs_readonly_root"></a>
<a id="arniko_tf_ecs_service_no_public_ip"></a>
<a id="arniko_tf_efs_access_point_root"></a>
<a id="arniko_tf_efs_access_point_user"></a>
<a id="arniko_tf_efs_cmk"></a>
<a id="arniko_tf_efs_encrypted"></a>
<a id="arniko_tf_eks_control_plane_logging"></a>
<a id="arniko_tf_eks_node_group_remote_access"></a>
<a id="arniko_tf_eks_private_endpoint"></a>
<a id="arniko_tf_eks_public_access_cidrs"></a>
<a id="arniko_tf_eks_secrets_encryption"></a>
<a id="arniko_tf_elasticache_at_rest"></a>
<a id="arniko_tf_elasticache_backup"></a>
<a id="arniko_tf_elasticache_cmk"></a>
<a id="arniko_tf_elasticache_failover"></a>
<a id="arniko_tf_elasticache_subnet_group"></a>
<a id="arniko_tf_elasticache_transit"></a>
<a id="arniko_tf_elb_access_logging"></a>
<a id="arniko_tf_elb_cross_zone"></a>
<a id="arniko_tf_elb_listener_tls"></a>
<a id="arniko_tf_firehose_cmk"></a>
<a id="arniko_tf_firehose_encrypted"></a>
<a id="arniko_tf_fsx_cmk"></a>
<a id="arniko_tf_gcp_bigquery_cmek"></a>
<a id="arniko_tf_gcp_bigquery_public_access"></a>
<a id="arniko_tf_gcp_bucket_cmek"></a>
<a id="arniko_tf_gcp_bucket_iam_all_users"></a>
<a id="arniko_tf_gcp_bucket_logging"></a>
<a id="arniko_tf_gcp_bucket_public"></a>
<a id="arniko_tf_gcp_bucket_retention"></a>
<a id="arniko_tf_gcp_bucket_ubla"></a>
<a id="arniko_tf_gcp_bucket_versioning"></a>
<a id="arniko_tf_gcp_cluster_client_certificate"></a>
<a id="arniko_tf_gcp_cluster_legacy_abac"></a>
<a id="arniko_tf_gcp_cluster_master_authorized_networks"></a>
<a id="arniko_tf_gcp_cluster_network_policy"></a>
<a id="arniko_tf_gcp_cluster_private_nodes"></a>
<a id="arniko_tf_gcp_cluster_shielded_nodes"></a>
<a id="arniko_tf_gcp_firewall_all_ports"></a>
<a id="arniko_tf_gcp_firewall_http_open"></a>
<a id="arniko_tf_gcp_firewall_open"></a>
<a id="arniko_tf_gcp_firewall_rdp_open"></a>
<a id="arniko_tf_gcp_firewall_ssh_open"></a>
<a id="arniko_tf_gcp_instance_block_project_ssh_keys"></a>
<a id="arniko_tf_gcp_instance_ip_forwarding"></a>
<a id="arniko_tf_gcp_instance_os_login"></a>
<a id="arniko_tf_gcp_instance_public_ip"></a>
<a id="arniko_tf_gcp_instance_serial_port"></a>
<a id="arniko_tf_gcp_instance_service_account_scope"></a>
<a id="arniko_tf_gcp_instance_shielded_vm"></a>
<a id="arniko_tf_gcp_kms_rotation"></a>
<a id="arniko_tf_gcp_project_iam_default_service_account"></a>
<a id="arniko_tf_gcp_project_iam_primitive_roles"></a>
<a id="arniko_tf_gcp_project_iam_public_members"></a>
<a id="arniko_tf_gcp_pubsub_cmek"></a>
<a id="arniko_tf_gcp_secret_cmek"></a>
<a id="arniko_tf_gcp_sql_authorized_networks"></a>
<a id="arniko_tf_gcp_sql_backups"></a>
<a id="arniko_tf_gcp_sql_point_in_time_recovery"></a>
<a id="arniko_tf_gcp_sql_public_ip"></a>
<a id="arniko_tf_gcp_sql_require_ssl"></a>
<a id="arniko_tf_gcp_subnet_flow_logs"></a>
<a id="arniko_tf_guardduty_enabled"></a>
<a id="arniko_tf_iam_access_key_not_root"></a>
<a id="arniko_tf_iam_password_lowercase"></a>
<a id="arniko_tf_iam_password_max_age"></a>
<a id="arniko_tf_iam_password_min_length"></a>
<a id="arniko_tf_iam_password_numbers"></a>
<a id="arniko_tf_iam_password_reuse"></a>
<a id="arniko_tf_iam_password_symbols"></a>
<a id="arniko_tf_iam_password_uppercase"></a>
<a id="arniko_tf_iam_policy_document_no_wildcard_principal"></a>
<a id="arniko_tf_iam_wildcard_action"></a>
<a id="arniko_tf_iam_wildcard_resource"></a>
<a id="arniko_tf_keyspaces_cmk"></a>
<a id="arniko_tf_kinesis_cmk"></a>
<a id="arniko_tf_kinesis_encrypted"></a>
<a id="arniko_tf_kinesis_video_cmk"></a>
<a id="arniko_tf_kms_key_enabled"></a>
<a id="arniko_tf_kms_rotation"></a>
<a id="arniko_tf_lambda_code_signing"></a>
<a id="arniko_tf_lambda_concurrency_limit"></a>
<a id="arniko_tf_lambda_dlq"></a>
<a id="arniko_tf_lambda_env_kms"></a>
<a id="arniko_tf_lambda_in_vpc"></a>
<a id="arniko_tf_lambda_permission_not_public"></a>
<a id="arniko_tf_lambda_permission_source"></a>
<a id="arniko_tf_lambda_runtime_supported"></a>
<a id="arniko_tf_lambda_xray"></a>
<a id="arniko_tf_launch_config_no_public_ip"></a>
<a id="arniko_tf_launch_metadata_hop_limit"></a>
<a id="arniko_tf_lb_access_logging"></a>
<a id="arniko_tf_lb_deletion_protection"></a>
<a id="arniko_tf_lb_drop_invalid_headers"></a>
<a id="arniko_tf_lb_http_redirect"></a>
<a id="arniko_tf_lb_listener_https"></a>
<a id="arniko_tf_lb_listener_tls12"></a>
<a id="arniko_tf_log_group_kms"></a>
<a id="arniko_tf_log_group_retention"></a>
<a id="arniko_tf_memorydb_cmk"></a>
<a id="arniko_tf_mq_audit_logging"></a>
<a id="arniko_tf_mq_general_logging"></a>
<a id="arniko_tf_mq_private"></a>
<a id="arniko_tf_msk_encrypted"></a>
<a id="arniko_tf_msk_logging"></a>
<a id="arniko_tf_msk_private_brokers"></a>
<a id="arniko_tf_neptune_deletion_protection"></a>
<a id="arniko_tf_neptune_encrypted"></a>
<a id="arniko_tf_neptune_iam_auth"></a>
<a id="arniko_tf_neptune_logging"></a>
<a id="arniko_tf_opensearch_at_rest"></a>
<a id="arniko_tf_opensearch_fine_grained_access"></a>
<a id="arniko_tf_opensearch_https"></a>
<a id="arniko_tf_opensearch_logging"></a>
<a id="arniko_tf_opensearch_node_to_node"></a>
<a id="arniko_tf_opensearch_tls_policy"></a>
<a id="arniko_tf_opensearch_vpc"></a>
<a id="arniko_tf_qldb_deletion_protection"></a>
<a id="arniko_tf_rds_auto_minor_upgrade"></a>
<a id="arniko_tf_rds_backup_retention"></a>
<a id="arniko_tf_rds_cluster_cmk"></a>
<a id="arniko_tf_rds_cluster_deletion_protection"></a>
<a id="arniko_tf_rds_cluster_iam_auth"></a>
<a id="arniko_tf_rds_deletion_protection"></a>
<a id="arniko_tf_rds_encrypted"></a>
<a id="arniko_tf_rds_enhanced_monitoring"></a>
<a id="arniko_tf_rds_iam_auth"></a>
<a id="arniko_tf_rds_logs_exported"></a>
<a id="arniko_tf_rds_multi_az"></a>
<a id="arniko_tf_rds_performance_insights"></a>
<a id="arniko_tf_rds_public"></a>
<a id="arniko_tf_redshift_cmk"></a>
<a id="arniko_tf_redshift_encrypted"></a>
<a id="arniko_tf_redshift_private"></a>
<a id="arniko_tf_redshift_snapshots"></a>
<a id="arniko_tf_redshift_vpc"></a>
<a id="arniko_tf_s3_acl_public_write"></a>
<a id="arniko_tf_s3_block_public_acls"></a>
<a id="arniko_tf_s3_encryption"></a>
<a id="arniko_tf_s3_has_public_access_block"></a>
<a id="arniko_tf_s3_lifecycle_abort_incomplete"></a>
<a id="arniko_tf_s3_logging"></a>
<a id="arniko_tf_s3_ownership_acls_disabled"></a>
<a id="arniko_tf_s3_pab_block_public_policy"></a>
<a id="arniko_tf_s3_pab_ignore_public_acls"></a>
<a id="arniko_tf_s3_pab_restrict_public_buckets"></a>
<a id="arniko_tf_s3_public_acl"></a>
<a id="arniko_tf_s3_versioning"></a>
<a id="arniko_tf_s3_versioning_status"></a>
<a id="arniko_tf_sagemaker_direct_internet"></a>
<a id="arniko_tf_secret_cmk"></a>
<a id="arniko_tf_sg_open_rdp"></a>
<a id="arniko_tf_sg_open_ssh"></a>
<a id="arniko_tf_sg_open_to_world"></a>
<a id="arniko_tf_sns_encrypted"></a>
<a id="arniko_tf_sns_policy_public"></a>
<a id="arniko_tf_sqs_cmk"></a>
<a id="arniko_tf_sqs_encrypted"></a>
<a id="arniko_tf_sqs_policy_all_actions"></a>
<a id="arniko_tf_sqs_policy_public"></a>
<a id="arniko_tf_ssm_cmk"></a>
<a id="arniko_tf_ssm_secure_string"></a>
<a id="arniko_tf_subnet_no_public_ip"></a>
<a id="arniko_tf_target_group_health_check"></a>
<a id="arniko_tf_target_group_https"></a>
<a id="arniko_tf_timestream_cmk"></a>
<a id="arniko_tf_waf_web_acl_has_rules"></a>
<a id="arniko_trust_boundary_java"></a>
<a id="arniko_trust_boundary_session_key_python"></a>
<a id="arniko_weak_crypto_c"></a>
<a id="arniko_weak_crypto_cipher_javascript"></a>
<a id="arniko_weak_crypto_csharp"></a>
<a id="arniko_weak_crypto_go"></a>
<a id="arniko_weak_crypto_hash_javascript"></a>
<a id="arniko_weak_crypto_java"></a>
<a id="arniko_weak_crypto_kotlin"></a>
<a id="arniko_weak_crypto_php"></a>
<a id="arniko_weak_crypto_python"></a>
<a id="arniko_weak_crypto_ruby"></a>
<a id="arniko_weak_crypto_scala"></a>
<a id="arniko_weak_crypto_swift"></a>
<a id="arniko_weak_random_java"></a>
<a id="arniko_weak_randomness_kotlin"></a>
<a id="arniko_weak_randomness_scala"></a>
<a id="arniko_xmlinputfactory_xxe_java"></a>
<a id="arniko_xpath_injection_java"></a>
<a id="arniko_xpath_injection_python"></a>
<a id="arniko_xss_java"></a>
<a id="arniko_xxe_external_entities_enabled_python"></a>
<a id="arniko_xxe_scala"></a>
<a id="arniko_xxe_untrusted_xml_python"></a>
<a id="aws_documented_example_key"></a>
<a id="azurite_emulator_key"></a>
<a id="betterleaks_test_value"></a>
<a id="branch_io_publishable_key"></a>
<a id="cloudflare_turnstile_site_key"></a>
<a id="environment_interpolation"></a>
<a id="firebase_cloud_messaging_key"></a>
<a id="hcaptcha_site_key"></a>
<a id="launchdarkly_client_side_id"></a>
<a id="launchdarkly_mobile_key"></a>
<a id="letters_only_placeholder"></a>
<a id="mapbox_public_token"></a>
<a id="mercadopago_public_key"></a>
<a id="one_repeated_character"></a>
<a id="placeholder_phrasing"></a>
<a id="plaid_sandbox_key"></a>
<a id="posthog_project_key"></a>
<a id="pubnub_publish_key"></a>
<a id="puppeteer_recaptcha_key"></a>
<a id="recaptcha_v2_site_key"></a>
<a id="sentry_dsn"></a>
<a id="stripe_publishable_key"></a>
<a id="stripe_restricted_test_key"></a>
<a id="supabase_anon_jwt"></a>
<a id="supabase_publishable_key"></a>
<a id="yandex_smartcaptcha_site_key"></a>
<a id="arniko_mcp_command_injection_python"></a>
<a id="arniko_mcp_ssrf_python"></a>
<a id="arniko_mcp_credential_in_response_python"></a>
<a id="arniko_mcp_unsanitized_return_python"></a>
<a id="arniko_mcp_hardcoded_config_secret_python"></a>
<a id="arniko_llm_output_to_exec_python"></a>
<a id="arniko_mcp_tool_poisoning_python"></a>
<a id="arniko_mcp_command_injection_javascript"></a>
<a id="arniko_mcp_ssrf_javascript"></a>
<a id="arniko_mcp_credential_in_response_javascript"></a>
<a id="arniko_mcp_unsanitized_return_javascript"></a>
<a id="arniko_mcp_hardcoded_config_secret_javascript"></a>
<a id="arniko_llm_output_to_exec_javascript"></a>
<a id="arniko_mcp_tool_poisoning_javascript"></a>
