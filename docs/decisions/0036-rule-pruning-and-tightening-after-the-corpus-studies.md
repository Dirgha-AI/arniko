# 0036. Rule pruning and tightening after the 32- and 101-repository studies

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `rules/first-party/python.yml`, `rules/first-party/javascript.yml`, `rules/first-party/java.yml`, `rules/first-party/php.yml`, `rules/first-party/ruby.yml`, `rules/first-party/go.yml`, `rules/python-web/python-web.yml`, `benchmark/suites/owasp-java.json`, `benchmark/suites/owasp-python.json`, `benchmark/rule-matrix.json`, `docs/rule-matrix.md`, `docs/language-packs-recall.md`
- **Decision owner:** Department 3 — Rules and detection

## Context

Two labelled corpora measure the default install:

- the 32-repository study (`benchmark/real-repos/`, 136 non-informational alerts, 20 true positives, 115 false positives, 1 abstain);
- the 101-repository fleet corpus (5,121 deduped findings; 5,141 raw: 107 verified true positives, 4,435 verified false positives and 576 needs-model remaining on the deduped set, 4,452 and 579 on the raw set).

On the 101-repository corpus the Opengrep findings are dominated by a few rules
whose matches are mostly not the weakness the rule names:

- `arniko.hardcoded-credentials.javascript` (2,667 findings, 17 labelled TP): values that are URLs, paths, identifiers, header names or common words.
- `arniko.deserialization.python` (588 findings, 1 labelled TP): `$YAML.load($S)` matched `json.load`, `tomllib.load`, `self.load` and a bare `load(...)`.
- `arniko.sql-injection.javascript` (213 findings, 0 TP): `$DB.get($SQL, ...)` and `$DB.all($SQL, ...)` matched `Map.get` and `Promise.all`.
- `arniko.hardcoded-credentials.python` (189 findings, 4 labelled TP): values that are names, env-var names, header names or common words.
- `arniko.reflected-xss.python` (123 findings, 0 TP): `Response($BODY, ...)` matched Django REST Framework's JSON responses.
- `arniko.weak-crypto.python` (106 findings, 0 TP on this corpus; 3 of them `$H.md5`/`$H.sha1` matches on `_hashlib.md5` and `C.md5`): the `$H.md5`/`$H.sha1` patterns are removed, the `hashlib.*` patterns stay.
- `arniko.command-injection.javascript` (84 findings, 0 TP): a bare `exec($CMD)` and `$CP.exec($CMD, ...)` matched `RegExp.exec(tainted)`.
- `arniko.weak-crypto.hash.javascript` (48 findings, 0 TP on either corpus): `createHash("md5"|"sha1")` for cache keys, filenames and ETags.

On the 32-repository corpus the same rules account for 7 of the 46 kept false
positives (`deserialization.python` 7) and the hardcoded-credentials rules for 7
more (JavaScript 3, Java 2, PHP 2).

## Decision

Tighten the patterns that over-match, and prune the one rule with no true
positive on either corpus. Every change is a narrowing of what the rule names,
not a new heuristic:

- **`arniko.deserialization.python` 1.4.0.** `$YAML.load($S)` is restricted to `yaml`, `ruamel` and `ruamel.yaml` receivers, and the unsafe ruamel loader forms (`YAML(typ="unsafe")`, chained or assigned to a variable in the same block) stay. `json.load`, `tomllib.load`, `self.load` and a bare `load(...)` are no longer reported. `yaml.load`, `pickle.load(s)`, `cPickle.load(s)`, `marshal.load(s)` and `dill.load(s)` stay.
- **`arniko.command-injection.javascript` 1.2.0.** The bare `exec($CMD)` sink is removed, and a receiver call is a sink only when the receiver is named `child_process`, `cp`, `proc`, `shell`, `cmd` or `command`. `execSync($CMD, ...)` stays.
- **`arniko.sql-injection.javascript` 1.2.0.** `$DB.get($SQL, ...)` and `$DB.all($SQL, ...)` are sinks only when `$DB` is a database-like receiver. The receivers are `db`, `database`, `pool`, `conn`, `connection`, `client`, `sql`, `sqlite`, `pg`, `mysql`, `mssql`, `oracle`, `knex`, `sequelize`, `prisma`, `drizzle`, `trx`, `tx`, `stmt`, `statement` and `query`; `Map.get` and `Promise.all` are no longer reported. `query`, `raw` and `execute` stay.
- **`arniko.reflected-xss.python` 1.2.0.** `Response($BODY, ...)` is removed. `HttpResponse`, `make_response`, `render_template_string`, `Markup`, `$RESPONSE.write` and the `return $BODY` accumulator stay.
- **`arniko.weak-crypto.python` 1.4.0.** `$H.md5(...)` and `$H.sha1(...)` are removed. `hashlib.md5`, `hashlib.sha1`, `hashlib.new("md5"|"sha1")` and the cipher patterns stay.
- **`arniko.weak-crypto.ruby` 2.1.0.** `Digest::MD5.digest(...)` and `Digest::SHA1.digest(...)` are removed; `hexdigest`, `Digest::MD5.new`, `Digest::SHA1.new` and the weak-cipher patterns stay.
- **`arniko.hardcoded-credentials.python` 1.4.0, `.javascript` 1.2.0, `.java` 2.1.0, `.php` 2.1.0 (and `.go` 2.1.0 from the earlier precision change).** A secret-shaped literal is required: twelve characters or more, at least one letter and one digit, no URL, no placeholder word. A value that is a URL, a path, a regex, an all-uppercase identifier with an underscore (an env-var name) or a camelCase identifier, a dotted or kebab-case name, or lowercase words without digits is treated as a name or placeholder. A name ending in a non-secret suffix (`_URL`, `_REGEX`, `_HEADER`, `_PATH`, `_PREFIX`, `_COUNT`, …) is not reported.
- **`arniko.weak-crypto.hash.javascript` is pruned.** It produced no true positive on either corpus. The cipher rule and the other languages' weak-crypto rules stay.

`arniko.weak-crypto.php` is **not** pruned. Its 10 composer alerts are false
positives, but the pattern is a real weak-hash use (`hash('md5', $password)`).
The 10 alerts are also 10 of the 19 resolved alerts on the 32-repository study.
Pruning them would drop the resolved rate below the sprint's target. The
follow-up is context narrowing, not deletion.

The default-install OWASP Java 1.2 and Python 0.1 rows were re-run on engine
0.3.0 at 2026-12-27T21:10:58Z and 2026-12-27T21:11:12Z so the committed digests
name the packs that ran (`sha256:e0f8c5aa…`). The three
`descriptor-with-first-party-python*` rows were re-run between
2026-12-27T21:12:10Z and 2026-12-27T21:14:04Z (`sha256:948e6957…`). Neither
figure moved: the default install is 61.3% TPR / 8.5% FPR on Java and 56.6%
TPR / 12.2% FPR on Python, CWE-matched. The Java line is in the citable set;
the Python line is a record run, not in the citable set.

## Consequences

- On the 32-repository study the kept corpus loses 15 false positives: 7 from
  `deserialization.python`, 7 from the hardcoded-credentials rules and the
  redis-rb `weak-crypto.ruby` alert from the Ruby tightening; no true positive
  is lost. The 51 judged alerts left are 20 TP, 30 FP and 1 abstain
  (precision 40.0%), with 18 resolved (35.3%) and 24 unknown (47.1%). The 61
  credential alerts are suppressed by the `arniko-secrets` 2.3.0 allowlists
  from #64, already on `main`.
- On the 101-repository fleet corpus the re-scan reports 1,384 findings. The
  baseline is 5,121 deduped findings: 107 verified TP, 4,435 FP, 576
  needs-model remaining and 3 uncertain. Of the new findings, 359 test-path
  findings are `not_applicable` (358 FP and 1 new finding) and 1,025 are
  judged (86 TP, 644 FP, 289 needs-model remaining, 1 uncertain, 5 new
  findings). The rules remove 3,743 findings (3,433 FP, 21 verified-TP labels,
  287 needs-model, 2 uncertain). Of those, 3,555 are removed by the tightened
  rules in this change, 48 by pruning `weak-crypto.hash.javascript`, 5 by
  `arniko.hardcoded-credentials.go` 2.1.0 from #65 and 135 by the
  `arniko-secrets` 2.3.0 allowlists from #64. Of the 21 removed TP labels, 20
  are false positives on inspection (paths, cache prefixes, i18n keys, storage
  key names, metrics keys, IPC channel names, placeholders, a route path) and
  1 is a genuine TP (`langchain_core.load.load` in promptise-com/Foundry). FP
  drops from 4,435 to 1,002 (−77.4%) and judged FP from 4,435 to 644 (−85.5%);
  judged precision rises from 2.36% to 11.8% (opengrep judged 0.72% → 3.7%,
  arniko-secrets judged 5.2% → 75.0%, arniko-iac 14.9% → 15.1%).
- A real secret that is a lowercase word, a path or a URL is no longer
  reported by the hardcoded-credentials rules; the secrets pack is the
  provider-aware detector and stays unchanged.
- A `child_process.exec` call through a receiver with another name is no
  longer reported by the command-injection rule; `cp.exec`, `child_process.exec`
  and `execSync` stay. A destructured or aliased `exec` imported from
  `child_process` (`const { exec } = require('child_process')`,
  `import { exec as run } from 'child_process'`) is still reported: the engine
  resolves the binding to `child_process.exec`, which the receiver pattern
  matches.
- A `.get(sql)`/`.all(sql)` call on a receiver not named like a database (for
  example a variable named `q`) is no longer reported by
  `sql-injection.javascript`; `query`, `raw` and `execute` stay for every
  receiver. Dropping `$H.md5`/`$H.sha1` loses aliased imports (`import hashlib
  as h`). Both are accepted trade-offs: the removed patterns produced no true
  positive on either corpus.

## What would reverse this

A labelled true positive on either corpus that one of the removed patterns
caught, or a rule whose removed sink turns out to carry real findings in a
later study.
