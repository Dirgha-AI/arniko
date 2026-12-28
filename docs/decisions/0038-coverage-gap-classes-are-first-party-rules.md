# 0038. The coverage-gap classes are first-party rules scoped to the language that has them

- **Status:** Accepted
- **Date:** 2026-12-28
- **Governs:** `rules/first-party/python.yml`, `rules/first-party/javascript.yml`, `rules/first-party/yaml.yml`, `rules/first-party/html.yml`, `src/scanners/ruleSources.ts`, `tests/scanners/first-party-rules.test.ts`, `tests/scanners/sast-coverage-rules.test.ts`, `tests/fixtures/rules/`, `benchmark/rules/fixtures/`, `benchmark/suites/owasp-python.json`, `docs/rule-matrix.md`
- **Decision owner:** Department 3 — Rules and detection

## Context

The SANC-374 fleet study measured the default install against the registry's `p/default` rule set on the same 249-repository corpus. The registry's top rules covered nine classes this package had no rule for. GitHub Actions mutable tags produced 4,558 findings. Missing subresource integrity produced 1,901. SQLAlchemy raw SQL produced 1,062 `execute` findings and 277 `text` findings. Regex injection produced 1,023. Format strings produced 863 JavaScript findings and 449 Python findings. Dynamic `urllib` URLs produced 714. Insecure WebSockets produced 622. Logger credential leaks produced 341. Non-literal imports produced 299.

The 448 line-based union true-positive buckets are dominated by IaC, secrets and weak-crypto classes. None of the nine appears in them. The gap is a coverage gap against the registry's rule inventory. It is not a bucket the study's labels could recover.

The registry's rules are LGPL-2.1 with Commons Clause. They are opt-in and never bundled. Their findings on the corpus are mostly false positives. The SRI rule flags `<link rel="canonical">`. The WebSocket rule flags comments and documentation. The logger rule flags `Max tokens` and `len(secrets)`. The import rule flags plugin loaders. The `urllib` rule flags `Request` objects. The format-string rule flags `console.error` template literals. The SQLAlchemy rule flags constants, placeholders and `Identifier` calls. Copying them would add volume without adding detections.

## Decision

Twelve precision-first rules join `rules/first-party/`. Each carries `metadata.cwe`, `metadata.owasp`, `metadata.arniko.class` and `metadata.arniko.limitation`.

- `python.yml` 1.5.0: `arniko.sqlalchemy-raw-sql.python` and `arniko.sqlalchemy-text.python` (`sqlalchemy-raw-sql`), `arniko.dynamic-urllib.python` (`dynamic-urllib`), `arniko.logger-credential-leak.python` (`logger-credential-leak`), `arniko.non-literal-import.python` (`non-literal-import`) and `arniko.insecure-websocket.python` (`insecure-websocket`);
- `javascript.yml` 1.4.0: `arniko.regex-injection.javascript` (`regex-injection`), `arniko.unsafe-formatstring.javascript` (`unsafe-formatstring`) and `arniko.insecure-websocket.javascript` (`insecure-websocket`);
- `yaml.yml` 1.0.0, pack `arniko-core-yaml`: `arniko.github-actions-pinning.yaml` (`github-actions-pinning`);
- `html.yml` 1.0.0, pack `arniko-core-html`: `arniko.missing-sri.html` (`missing-sri`).

The taint rules follow request data in the same file only. Those rules are `dynamic-urllib`, `non-literal-import`, `unsafe-formatstring` and `regex-injection`. `quote`, `quote_plus`, `escapeRegExp` and the other escape helpers are sanitisers.

The pattern rules exclude the safe shapes. SQLAlchemy requires a connection-like receiver and a dynamic string. It treats `int`, `float`, `Identifier` and `quote_ident` as safe. The logger rule requires a credential-named argument. It excludes counts, lengths, ids and redacted values. The WebSocket rules require a literal or template `ws://` URL that is not loopback. The GitHub Actions rule excludes `./` and `docker://` references and 40-character SHA pins. The SRI rule excludes relative URLs, loopback hosts, Google Fonts and tag hosts, and tags that carry `integrity=`.

`FIRST_PARTY_CLASSES_BY_LANGUAGE` claims the new classes for the language that has them. `FirstPartyLanguage` gains `yaml` and `html`. The shared six-class floor is unchanged. Every rule has a planted-defect and corrected pair under `tests/fixtures/rules/`. Every rule has a `vulnerable`/`safe`/`negative` triple under `benchmark/rules/fixtures/`. Every rule has a precision case in `tests/scanners/sast-coverage-rules.test.ts`.

## Consequences

- A default install covers the nine classes offline. The rules are Apache-2.0 OR MPL-2.0. They need no registry fetch and no licence acceptance.
- The OWASP Python 0.1 default-install figure did not move: 56.6% TPR at 12.2% FPR, CWE-matched. The finding count stayed at 476. None of the new rules fires on the suite's cases. The OWASP Java default-install figure did not move either: 61.3% TPR at 8.5% FPR. On the Java suite the two markup rules report 96 findings on unlabelled suite files: 6 GitHub Actions pins and 90 missing-SRI tags. The Java finding count rose from 1,344 to 1,440. No labelled case changed.
- The GitHub Actions rule reports every remote action pinned to a mutable tag. That includes `actions/*`. A repository that pins third-party actions but not GitHub's own will see those findings. The rule's limitation says so.
- The SRI rule is a regex over HTML tags. It does not see a `<script>` element created by JavaScript. It does not verify a hash that is present.
- The `urllib` rule follows request data only. It restricts `$OPENER.open` and `retrieve` to opener-named receivers. A URL held in a configuration constant is not reported. The registry's rule reports it.
- The logger rule misses a secret under an innocuous variable name. It also misses a dictionary key such as `payload["token"]`.
- The regex rule follows request data only. A pattern built from a function parameter or a constant is not reported. The registry's rule reports every non-literal `RegExp` argument, which on the corpus is mostly dynamic regexes built from constants and loop variables.
- The SQLAlchemy rules do not follow a statement built in one statement and executed in another. A plain DB-API `cursor.execute` is left to the `sql-injection` rule.
- The new packs join the `arniko-core` source directory. The shipped-default rule digest therefore changes. The OWASP Python and Java default-install runs were re-run on 28 December 2026. The committed documents name the rules that ran.

## What would reverse this

A corpus measurement where one of the new rules is mostly false positives on shipping paths. Also a class where the registry's rule finds true positives this design misses often enough that the precision-first exclusions cost more than they save.
