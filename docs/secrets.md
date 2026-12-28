# Secrets

The credential pack is Arniko's own detector. It runs in-process, with no binary
and no network, beside TruffleHog and Betterleaks rather than instead of them.
A finding names the pack and the version that produced it.

TruffleHog is optional and user-installed. It is AGPL-3.0-only, is never bundled
or linked, and is invoked only as a separate process when its binary is present.
The adapter reports `skipped` with a reason when the binary is absent, never a
clean result. Verification is off by default with `--no-verification`, so the
adapter makes no outbound request unless `verify: true` or `onlyVerified: true`
is set explicitly. Arniko copies no detector code from it.

## What the pack holds

Pack `arniko-secrets` version `2.4.0` holds 207 rules over 175 providers, and 31
denylist entries. It started at 50 rules. Version 2.1.0 added the decode policy
below, so the 200 rules from that version also run inside an encoded value where
they declare high confidence. Version 2.2.0 adds three rules: Stripe webhook
signing secrets, Slack app signing secrets, and GitHub App client secrets; 110
rules are eligible inside an encoded value.

Version 2.3.0 adds per-rule allowlists. `arniko.secret.basic-auth-url-password`
allows placeholder passwords and example hosts. Six rules allow test, fixture,
example and documentation paths, which reported test material in the
real-repository study. Documentation and text files (`.md`, `.mdx`, `.rst`,
`.txt`) are excluded for those six rules because they are placeholder-heavy; a
live credential pasted into a README is not reported by them.

Version 2.4.0 adds a pack-wide context allowlist and four rules. The allowlist
`test-fixture-example-doc-path` applies to every rule. A credential-shaped value
in a test, fixture, example, demo, cookbook, tutorial, playground, sandbox,
template or documentation path is sample data, not a deployed credential.

The paths include `.md`, `.mdx`, `.rst`, `.adoc`, README, CHANGELOG,
`.env.example`, `*.example`, `*.test.*`, `*_test.*` and `*Test.*`. A
live-looking value in application source still reports.

The four new rules are `arniko.secret.generic-api-key`,
`arniko.secret.aws-bedrock-api-key`, `arniko.secret.age-secret-key` and
`arniko.secret.sourcegraph-access-token`. The generic rule reports a
high-entropy value assigned to a credential-named key. It has low severity, so
a provider rule wins when both explain the same value. The Bedrock rule accepts
a key before any non-base64 delimiter, including comma, brace, bracket and
parenthesis, and covers the 132-character long-lived shape.

Its allowlists suppress code expressions (`++state.nextToken`,
`env.S3_SECRET_KEY`, `workspace_items.lease_token+1`), dotted property
accesses (`cfg.datadogRumClientToken`, `window.__WB_TOKEN__`), hyphenated and
dotted identifiers (`astron-bootstrap-managed-v1`, `deepseek-r1-distill-qwen`,
`AgileBits.1Password`) and truncated examples (`eyJ…`). They also suppress
client-side tokens (Mixpanel project tokens, Datadog RUM client tokens) and
`${VAR:-default}` template defaults. The allowlists are match-scoped: they test
the text the rule matched, so a benign construct on a line does not silence a
different credential on the same line. UUID-shaped values and high-entropy
values with separators still report. 113 rules are eligible inside an encoded
value.

`arniko.secret.private-key-block` now requires a line break after the header and
a PEM body of at least 40 base64 characters; an indented body in a YAML block
still reports. A header named in a regex, a comment, a string concatenation or
a same-line string is not reported.

`arniko.secret.database-uri-password` covers more URI schemes (CockroachDB,
ClickHouse, Neo4j, NATS, Kafka, LDAP, SFTP, FTP, SMTP, IMAP, Elasticsearch,
OpenSearch, Cassandra, InfluxDB) and suppresses example and loopback hosts. A
captured password that ends in a `${…}` template variable is a template, while
a literal password beside a template-variable user still reports.
`arniko.secret.jdbc-password` and `arniko.secret.basic-auth-url-password`
suppress example hosts and masked or placeholder passwords.

The denylist adds `placeholder-value` for masked values, placeholder words and
leetspeak stand-ins such as `***`, `pass-word-12`, `pa$$word` and
`your-api-key-here`. It adds `file-path-value` for a filesystem path or file
name. `letters-only-placeholder` now matches only name-shaped values (segments
of one to three camelCase or PascalCase words), so a dotted value with a
credential's entropy still reports.

`environment-interpolation` now covers template variables such as `${{…}}`,
`{{…}}`, `${…}`, `$VAR`, `%VAR%`, `%(var)s`, `{var}`, `#{var}` and `$(VAR)`.
It also covers `env:`, `vault:`, `ssm:`, `op:`, `secret:`, `keyring:`, `file:`,
`arn:…:secretsmanager:…`, `process.env`, `os.environ`, `os.getenv`,
`import.meta.env`, `Deno.env`, `System.getenv`, `ENV[`, `secrets.` and
`config.`. The documented AWS example key covers the `+` variant of the example
secret and the AWS SigV4 test-suite vectors (`AKIDEXAMPLE/…` and the published
session token). The Edge TTS trusted client token is a public constant and is
on the denylist too.

## Rubric v1.1 filters

Two context filters follow the spot-check rubric v1.1 (28 December 2026). A
public client-side key is not a secret. `src/triage/publicClientKeys.ts`
excludes a Google API key in a Firebase web or Android config, a
`google-services.json` or `GoogleService-Info.plist` file, a public maps,
analytics or CrUX bundle, or a client-side env name. It excludes a Google OAuth
client secret in an installed-app client secret JSON or an installed-app,
desktop or CLI OAuth client config. It excludes a Supabase anon JWT whose
payload names the Supabase issuer and the `anon` role.

A service-account JSON, a web OAuth client and a server-side API key stay
reported. Signals are read from the alert line and the object literal or script
block that encloses it, never a window of unrelated lines. An alert line with
more than one candidate value stays reported. The finding is `not_applicable`
with the `public-client-key` exclusion named.

A finding a policy rule escalated stays reported. `arniko scan` and `arniko ci`
mark an escalated finding with `metadata.policyEscalated`, and the filter keeps
it.

The test-path filter also excludes fixture, mock, stub and snapshot files
(`*.fixture.*`, `*.mock.*`, `*.stub.*`, `*.snap`, `__mocks__/`, `mocks/`,
`__snapshots__/`). A test that checks a key is stripped from a bundle is test
code too.

| Family | Examples |
| --- | --- |
| Cloud and infrastructure | AWS key ids, GCP OAuth secrets, Azure SAS, Tencent, Akamai, Exoscale, Backblaze, Linode, Fly.io |
| Source control and CI | GitHub, GitLab (four token kinds), Jenkins, CircleCI, Buildkite, Tailscale |
| Package registries | npm, PyPI, crates.io, NuGet, JFrog, SonarQube |
| Payments | Stripe, Square, Braintree, Adyen, Plaid, Mollie, Flutterwave |
| Model providers | OpenAI, Anthropic, Hugging Face, Cohere, Groq, OpenRouter, xAI, ElevenLabs |
| Messaging | Slack, Discord, Telegram, Twilio, Resend, Postmark, Teams and Google Chat webhooks |
| Observability | Datadog, New Relic, Sentry, Honeycomb, Splunk, Rollbar, Bugsnag, Axiom |
| Data platforms | Databricks, PlanetScale, Neon, InfluxDB, MongoDB Atlas, Upstash |
| Developer tools | Notion, Figma, Linear, Airtable, Asana, Atlassian, ClickUp, Postman, Snyk |

Betterleaks v1.10.1 ships 480 rules. Arniko is at 43% of that count and does not claim parity. The difference is deliberate. A rule here carries fixtures that hold it to firing on a leak and staying quiet on a safe twin.

The pack refuses to load with a rule that has neither.

## Validation and its gaps

The count is 177 rules marked `needs_validation` and 30 that a credentialed scan
can ask about.

Validation is off by default. `arniko scan --validate-secrets` turns it on, and
thirty rules can then ask their provider whether the credential is live.

Every other rule declares `needsValidation:` with one sentence saying why it
cannot. The loader refuses a rule that declares neither or both, so a
credentialed scan never reads a missing verdict as a clean one. A finding from
such a rule carries `validationStatus: needs_validation` and the pack's reason.

The rules that are probed meet four conditions. The endpoint is a fixed https host from a table, never built from the finding. The credential travels in a header, never in a URL. A redirect is not followed.

Nothing is logged.

Four formats are deliberately left unprobed, and the pack says so per rule:

- **Telegram bot tokens** authenticate in the URL path, and a path is what proxy
  logs keep.
- **Twilio keys** need the account sid and the key secret beside them.
- **Vault tokens** need a server address the finding cannot know.
- **Mailchimp keys** name their own data centre in the suffix, so the host would
  come from the credential.

## Pairs and suppression

A rule may declare a partner rule and a line window. An AWS access key id is
reported with its secret key when both sit within twelve lines, and once rather
than twice. Half a pair is not reported: an id with no secret is a shape.

The denylist holds values that are safe to publish, each with the reason. It
covers Stripe publishable keys, Supabase anon keys, captcha site keys, Sentry
DSNs, environment-variable references, template variables, placeholder and
masked values (`placeholder-value`) and filesystem paths (`file-path-value`).
It also covers AWS's own documented example key.

One entry covers placeholder phrasing rather than a format. A value made only of
letters and digits that contains `YOUR`, `REPLACE` or `CHANGE` is an instruction
to the reader. An entropy floor does not catch those: a sentence written at a
real key's length measures about 4 bits per character, which is a plausible key.
`placeholder-value` covers the same idea across separators and leetspeak:
`your-api-key-here`, `pass-word-12`, `pa$$word`, `p@ssword`, `s3cr3t`, `***`
and `...` are not literal credentials.

Two behaviours are tested for every pairing rule. Two adjacent credential pairs
must keep their own secret, so a falling window cannot cross the wires. A
denylisted example key never absorbs the live secret beside it: the pack reports
the secret instead of dropping the pair.

## History, remotes and encoding

A credential that was committed and then deleted is still in every clone taken
before the deletion. A scan of the files as they stand reports that repository as
clean. `arniko scan --history` adds a pass over the history beside the file pass,
and a target that is a git URL is cloned bare and read at its whole history.

The two passes answer different questions and both run. The file pass reads what
is on disk now, which includes what nobody committed: an ignored `.env`, a file
staged for the next commit. The history pass reads every commit any ref reaches.
When both find the same value at the same path, one finding is reported from the
file pass, because that is where the credential can be deleted now.

The walk follows gitleaks' shape: every ref, de-duplicated by blob rather than by commit, so a file edited fifty times is read once. Two things differ. Gitleaks parses a `git log -p` patch stream. Here the listing is git's own object format and the reader is `cat-file --batch`, whose framing is a byte count rather than a heuristic.

Every git call that fails becomes a failed result, because an empty findings array cannot tell a history with no credential in it from a history that was never read.

Each finding from the history pass carries the commit that introduced the blob, its author and date, and the blob's id. A commit subject is copied with any credential in it redacted, because people paste keys into commit messages and the finding is stored. A repository cloned shallow says so in `metadata.history.shallow`. A scan that stopped at its blob limit says so in `metadata.history.truncated`, with the count it did not read.

A repository with a missing object fails the scan and names the object.

What the history pass reads is what refs reach. An object that only a
rewritten-away commit held is not walked, and this scan makes no claim about it.

The pack also declares a decode policy. A credential inside a Kubernetes `Secret` data field is a credential. So is one inside a base64 pipeline variable or a percent-encoded query. A scan that reads only the literal text misses all three, and they are the same leak as a key written in plain sight.

The detector unwraps `base64`, `base64url`, `hex` and percent encoding, up to two levels, and tries the 113 rules that declare `high` confidence inside the result. The confidence gate replaces the keyword prefilter, which has nothing to match once the provider name is no longer in the text.

Three limits hold the false-positive rate down. A candidate is decoded only when
re-encoding the bytes reproduces it exactly, so a base64-shaped run is not
assumed to be base64. A decoded payload must be text, so a compressed file is not
matched against. And a decode that matches no rule reports nothing: this pack
does not report a well-formed blob as a maybe.

A finding from a decode names the chain in order, outermost first. `decodeSteps: ['base64', 'url']` means the file held a base64 value whose payload was url-encoded, and decoding it means base64 first, then url. The chain is on the finding in `metadata.decodeSteps`, and the finding's message says it in words. The JSON document carries that message.

The terminal table lists place, rule and severity, and does not carry it. The finding's line and column are the encoded form's own, because that is the line a reader has to open.

## Compatible TOML rule packs

`src/secrets/tomlRules.ts` loads a Gitleaks-compatible TOML pack into the same
compiled detector. The parser in `src/secrets/toml.ts` is a clean-room reader for
the subset rule packs use. It is not a general TOML implementation.

A pack carries `[[rules]]` entries with these fields:

| field | meaning |
| --- | --- |
| `id` | stable rule id, unique within the pack |
| `description` | sentence shown as the finding title |
| `regex` | the expression, with `secretGroup` selecting the captured value |
| `entropy` | optional Shannon floor, 0 to 8 bits per character |
| `secretGroup` | capture group index; `0` or absent means the whole match |
| `keywords` | lowercase prefilter, tried per file |
| `path` | optional path regex; a rule only runs on matching files |
| `allowlist` or `allowlists` | path, regex and stopword suppressions |

Allowlists support `condition = "OR"` (the default) or `"AND"`, `paths`,
`regexes`, `stopwords` (and the `stops` alias) and `regexTarget`. `regexTarget`
selects what an allowlist regex tests: `secret` (the captured value, the
default), `match` (the text the rule's expression matched) or `line` (the whole
line). A top-level `[allowlist]` or `[[allowlists]]` applies to every rule. A
rule with an explicit `path` is skipped on files outside it.

The loader refuses a malformed pack instead of dropping rules. It rejects a
missing id, description or regex, duplicate ids, invalid regex or path syntax,
entropy outside 0 to 8, a `secretGroup` past the regex's capture groups, an
unsupported field and an allowlist with no criteria. The digest is the sha256 of
the source text. A `.toml` path passed to the scanner's `packPath` uses this
loader; `arniko scan --secrets-rules <file>` sets it.

The committed fixture pack is `tests/fixtures/secrets/gitleaks-compat.toml`. Its
rules are authored for the fixture tests only. No third-party rule expression is
copied into this repository.

## Baselines

`src/secrets/baseline.ts` implements a fingerprint-based baseline for secret
findings. `arniko scan --write-secrets-baseline <file>` writes one. `arniko scan
--secrets-baseline <file>` applies one.

A fingerprint is sha256 over the rule id, the normalised path and the sha256 of
the credential. The baseline stores the fingerprint and a masked preview. It
never stores the raw value, and the parser refuses an entry with a `secret`
field.

Matching uses the fingerprint alone. A known credential stays suppressed after
its line moves. A new credential in another file is reported. A changed
credential at the same path and line has a different hash, so it is reported as
new. An entry that matches no current finding is surfaced as stale in
`metadata.baseline.stale`. Expired or malformed entries are refused and named.
An unreadable baseline fails the scan rather than letting findings pass as a
clean result.

## Added-lines history

`src/secrets/addedLines.ts` adds a diff-oriented history mode. Set
`history: { mode: 'added-lines' }` on the secrets scanner. It reads `git log -p
-U0 --all` from a local repository and scans only lines a commit added. Removed
lines are ignored. Each finding keeps the commit that added the line and the new
file line number.

The scan is bounded by `maxCommits`, `maxBytes` and `timeoutMs`. A limit that
stops the walk is reported in `metadata.history.truncated` with a skipped row.
A git failure throws and becomes a failed scan, never an empty result. The git
runner is injectable for tests, and the default runs only local `git log` with
no network command. The working-tree pass still runs beside it.

## Redaction

The credential is redacted once, in `toFinding`. Evidence carries a masked
preview of at most two characters at each end. Finding metadata carries a
`secretHash` and a `fingerprint`, not the value. Baseline entries carry a masked
preview and a fingerprint. The contract document and the SARIF projection carry
the redacted excerpt and the hash. Tests assert the raw value is absent from
every serialised output.

The optional external verification adapter scrubs the raw detection from its
evidence, description and metadata before returning a finding. Its result
records the AGPL-3.0-only licence and the external-binary invocation.

## Fixtures

Each rule carries three files under `benchmark/rules/fixtures/arniko-secrets/`.
`vulnerable/` holds a credential it must find. `safe/` holds the same label with a
value that must not match. `negative/` holds a look-alike or a documented
placeholder.

`tests/benchmark/shipped-packs.test.ts` runs every rule against its own three
files and fails when one is missing. `tests/secrets/coverage.test.ts` checks the
pair cases and the pack's shape. `tests/secrets/validation.test.ts` answers every
probe offline through an injected transport, so each verdict is tested without a
live credential. `tests/secrets/toml-rules.test.ts` covers the compatible TOML
loader against its committed fixture. `tests/secrets/baseline.test.ts` covers
fingerprint baselines. `tests/secrets/added-lines.test.ts` covers the fixture
repository history mode. `tests/secrets/redaction.test.ts` checks every output
for the raw value. `tests/secrets/real-repo-allowlists.test.ts` and
`tests/secrets/live-twin.test.ts` name the suppression each quiet case expects
and pair it with a live-looking twin in application source that must still
report.

`tests/fixtures/secrets/independent-{generic,pem,uri,short-token,cloud,header}/`
holds six credential families outside the rule-by-rule corpus. Each family has
`vulnerable/`, `safe/` and `negative/` files and a `labels.json` naming the rule
ids that must report and the filter ids that must suppress. The test reads the
fixtures from disk and judges each at a virtual `src/` path, so the test-path
allowlist does not mask the rule under test.

`benchmark/secrets-known19/` holds the redacted ledger of the 19 sampled
external true positives, recomputed by `scripts/secrets-known19.ts`. The ledger
records 19 rows over 16 unique locations, 7 exact, 18 file hits and 16
value-covered, adjudicated 15 true positive, 2 contested and 2 public-client-key
false positives. It carries no secret literal, matched substring, excerpt or
context line.

`benchmark/secrets-fleet101/` holds the 101-repository baseline and final join,
recomputed by `scripts/secrets-fleet101-join.ts`. The baseline has 102 findings: 82 not
applicable and 20 judged (12 true positive, 4 false positive, 4 new). The final
run has 11 findings, with 6 baseline true positives preserved exactly and 5 new.

## Adding a rule

Six steps, and the fifth is the one that gets skipped:

1. Write the expression with one capture group and a keyword prefilter.
2. Decide whether a probe is possible. If it is, add it to
   `src/secrets/validate.ts` and to `PROBE_ENDPOINTS`.
3. Otherwise write the `needsValidation:` reason, naming the mechanism.
4. Add the three fixtures.
5. Run `pnpm test tests/secrets tests/benchmark/shipped-packs.test.ts` and fix
   every failure. A rule that fires on its safe twin is not finished.
6. Bump the pack version in the header.
