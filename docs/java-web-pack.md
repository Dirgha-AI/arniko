# The Java web pack

`rules/java-web/java-web.yml` is `arniko-java-web` 1.0.0, one of the three packs
a default install runs. It covers five classes OWASP Benchmark Java does not
measure. This page records what it holds, where each rule came from, and what it
reports on that suite.

## Why the pack exists

OWASP Benchmark Java labels injection, path traversal, weak crypto, trust
boundaries and XSS across 2,740 servlet cases. A Java service that verifies no
JWT and leaves DOCTYPE enabled scores there exactly as one that does neither.
Those are the classes a code review files and a customer's pentest returns with,
and none of them was in any pack the product shipped before this one.

## What it covers

| class | CWE | rule |
| --- | --- | --- |
| `null-cipher` | CWE-327 | `new NullCipher()` |
| `rsa-no-padding` | CWE-780 | `Cipher.getInstance("RSA/…/NoPadding")`, literal or from `Properties` |
| `short-rsa-key` | CWE-326 | an RSA `KeyPairGenerator` initialised below 2048 bits |
| `hardcoded-crypto-key` | CWE-321 | `SecretKeySpec` from a string literal or a byte-array literal |
| `constant-gcm-nonce` | CWE-323 | `GCMParameterSpec` with a nonce from a string literal |
| `jwt-none-algorithm` | CWE-347 | auth0 `Algorithm.none()`, JWWT `SignatureAlgorithm.NONE` |
| `jwt-unverified-parse` | CWE-347 | auth0 `JWT.decode`, jjwt `parseClaimsJwt`, a keyless `Jwts.parser().parse()` |
| `jwt-hardcoded-secret` | CWE-798 | `Algorithm.HMAC256("…")`, `Keys.hmacShaKeyFor("…".getBytes())` |
| `csrf-disabled` | CWE-352 | `csrf().disable()`, `csrf(c -> c.disable())`, `csrf(W::disable)` |
| `permit-all-requests` | CWE-284 | `anyRequest().permitAll()`, a matcher of `"/**"` |
| `security-ignored` | CWE-284 | `WebSecurity.ignoring()` with `"/**"` |
| `documentbuilder-xxe` | CWE-611 | `DocumentBuilderFactory` with no hardening |
| `saxparser-xxe` | CWE-611 | `SAXParserFactory` with no hardening |
| `xmlinputfactory-xxe` | CWE-611 | StAX factory with external entities at the default |
| `ssrf-request-url` | CWE-918 | a servlet request value reaching `URL`, `InetSocketAddress` or `RestTemplate` |

Every rule declares `metadata.cwe`, `metadata.owasp`, `metadata.category`,
`metadata.arniko.class`, `metadata.arniko.source` and
`metadata.arniko.limitation`. The limitation field is a sentence saying where the
rule is weaker than the shape it was written from. A reviewer reads the gap in the
rule rather than finding it as a miss.

## Provenance

### Vendored: GitLab SAST rules, MIT

Source: <https://gitlab.com/gitlab-org/security-products/sast-rules>, commit
`83144bd`, read 24 November 2026. The repository's `LICENSE` puts all content
outside `doc/`, `ee/` and `jh/` under MIT (Expat), © GitLab Inc., and each rule
file repeats the grant in its own header. Three rules are vendored:

| our id | GitLab file | what changed |
| --- | --- | --- |
| `arniko.null-cipher.java` | `java/crypto/rule-NullCipher.yml` | id, message, metadata, fixtures, and the fully qualified `new javax.crypto.NullCipher()` added, which GitLab's pattern misses. |
| `arniko.rsa-no-padding.java` | `java/crypto/rule-RsaNoPadding.yml` | id, message, metadata, fixtures, and a third branch for the transformation held in a `static final` field, which GitLab's pattern misses. |
| `arniko.short-rsa-key.java` | `java/crypto/rule-InsufficientKeySizeRsa.yml` | id, message, metadata, fixtures. The `DSA` branch was dropped because no supported provider accepts a 1024-bit DSA key, so the branch fires only on code that cannot run. The `RSAKeyGenParameterSpec` branch is kept. |

### Read for behaviour, not copied

- `semgrep/semgrep-rules` at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`,
  directories `java/lang/security`, `java/jjwt`, `java/java-jwt` and
  `java/spring/security`. Licence: LGPL-2.1 plus Commons Clause v1.0, so the
  rule text is not redistributable and none of it is here.
- `Bearer/bearer-rules` at `main`, directory `rules/java/lang`. Licence:
  Elastic-2.0, read only.

What we changed in each case, and why:

- **XXE.** semgrep's three factory rules are taint rules carrying the factory
  from creation to the parse call, with a sanitiser for every hardening order.
  Ours keeps the two documented hardening forms — `disallow-doctype-decl` true,
  or both `external-general-entities` and `external-parameter-entities` false —
  and states that a factory created outside the calling method is invisible.
- **JWT.** Bearer names the jjwt `parse()` case; semgrep's
  `jwt-decode-without-verify` names the auth0 `decode()` case. One rule covers
  both, plus `parseClaimsJwt`, which both libraries document as unverified and
  neither upstream rule reports.
- **Spring CSRF.** semgrep's rule is the pattern `$OBJ.csrf(...).disable(...)`.
  That misses the Spring Security 6 lambda form, which is what a new application
  is written with, so ours carries all three forms.
- **SSRF.** Bearer's rule carries request input to `new URL(...).openConnection()`
  and to `InetSocketAddress`. GitLab's `java_ssrf_rule-SSRF` reports any
  non-literal URL, which fires on a `baseUrl` read from configuration — a grep,
  not a taint rule, and not adoptable under our fixture contract. Ours is taint,
  so it reports the request value and nothing else.
- **JWT `none`.** semgrep carries one rule per library; ours is one rule for the
  decision, because the defect is the same in both.

### Written from the class

`hardcoded-crypto-key`, `constant-gcm-nonce` and `permit-all-requests` had no
upstream rule we could take a pattern from. semgrep's `gcm-nonce-reuse` is the
closest, and this rule covers the same two shapes with its own text.
`security-ignored` covers `WebSecurity.ignoring()`, which neither set reports at
all.

## The fixtures

Every rule has three files under `rules/java-web/fixtures/<class>/`:

- `vulnerable/` — the weakness. The rule must fire.
- `safe/` — the same code with the weakness removed. No rule in the pack may fire.
- `negative/` — code that looks wrong and is not. One file names `NullCipher` in
  a refusal. Another builds a `Cipher` in `RSA/ECB/NoPadding` inside a `Set` that
  rejects it. A third sets `javax.xml.stream.isSupportingExternalEntities` by its
  string name. A fourth takes a URL whose host comes from configuration while the
  request value only reaches a log line.

`tests/scanners/web-pack-rules.test.ts` runs the real engine over all 45 files.
It fails if a rule misses its own vulnerable file. It fails if any rule in the
pack fires on any `safe` or `negative` file. It also fails if a finding arrives
under a rule id the pack does not declare.

The count is 15 rules, 45 files, and the run is on the record:

```sh
PATH=$HOME/.capy/work/bin:$PATH \
  opengrep scan --config rules/java-web/java-web.yml \
  --json --no-git-ignore --quiet rules/java-web/fixtures
```

That command printed 16 findings on 24 November 2026: one per vulnerable file,
plus one extra for `jwt-unverified-parse`, whose vulnerable fixture calls two
unverified entry points. Every `safe` and `negative` file printed nothing.

## What it costs a scan

The pack runs by default, and only where the target holds a Java file. The
adapter pays one engine invocation per rule source. Measured on a one-file tree,
that is 119 ms at best and 127 ms at the median.

A Python scan would have spent that on a pack that cannot match a byte of it. The
walk that decides is a `readdir` over the target that stops at the first `.java`:

| tree | files | walk | engine invocation saved |
| --- | --- | --- | --- |
| one-file Python fixture | 1 | 0.1 ms | 119–127 ms |
| `OWASP-Benchmark/BenchmarkPython` `testcode` | 1,230 | 0.4 ms | 119–127 ms |
| `OWASP-Benchmark/BenchmarkJava` `src/main/java` | 2,766 | 3.0 ms | 119–127 ms |
| this repository | 1,384 checked files | 2.4 ms | 119–127 ms |

Three answers keep a pack: the language is there, the walk could not finish
inside its entry cap, or the target could not be read. Only a completed walk that
found nothing drops it, and the drop is recorded in `excludedRuleSources` with
the extensions it looked for. An operator who names the pack in
`ARNIKO_RULES_SOURCES` runs it whatever the tree holds.

## What it costs on OWASP Benchmark Java

The suite labels nothing in these five classes, so every finding the pack
produces there is a false positive by construction. Measured against
`OWASP-Benchmark/BenchmarkJava` at `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`,
2,766 Java files under `src/main/java`:

```sh
opengrep scan --config rules/java-web/java-web.yml --json --quiet \
  --disable-version-check owasp-java/src/main/java
```

The pack reported **zero findings**. With `new URI(...)` as an SSRF sink it
reported seven, in six `pathtraver` cases labelled vulnerable and one labelled
safe (`BenchmarkTest01028`). Every one of them was a `file:` URI, which is a path
traversal and not a server-side request. The `URI` sink was removed rather than
the fixture adjusted; that history is why the rule's limitation names it.

## What it cannot see

Each of these is in the rule's own `arniko.limitation`, collected here so the
gaps are readable in one place. Every one was confirmed by running the rule over
a probe file that the note says it will not report.

**Misses.** A key decoded from base64 or read from an instance field. A secret
assembled by concatenation. A JWT `parse()` chained after `setSigningKey(...)`,
which jjwt verifies.

A request value that reaches okhttp, Apache HttpClient or `java.net.http`, because
each builds a request through an object the taint engine does not model here. An
`ignoring()` rule with `"/**"` among other paths.

**False positives.** A factory hardened by a helper method, or by a statically
imported constant, is reported as XXE. A fixed host with a request-derived path
segment is reported as SSRF. Both are accepted, and both are named in the rule
that produces them.
