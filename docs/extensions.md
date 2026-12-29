# Writing your own checks

A check is a rule about your code that Arniko did not ship. You write it without
forking Arniko. This page is the contract for doing that: the format, the
programmatic entry point, the compatibility promise, and the harness that proves a
check actually fires.

Four forms exist, and they report through one outcome vocabulary:

- **Declarative.** A YAML or JSON document in `arniko.check/1`. It names files and
  a text pattern. This covers a check over source code.
- **Rule collection.** A YAML or JSON document in `arniko.rules/1` holding several
  rules under a top-level `rules` key. Each rule names its languages and matches
  with the same text conditions a declarative check uses.
- **Infrastructure pack.** A YAML file in the format the shipped IaC checks use.
  It judges resources in Terraform, Kubernetes, CloudFormation, Dockerfile and IAM
  policy documents. Arniko reads it with the same schema and runs it on the same
  engine, so there is one set of rules about what a missing attribute means.
- **Plugin.** A module that exports `defineCheck({...})`. Use it when a check needs
  logic neither document format can express.

A bundle is a directory holding all four:

```
.arniko/checks/
  no-wildcard.check.yaml     # text check
  acme.rules.yaml            # rule collection
  tenant-log.check.mjs       # plugin
  buckets.iac.yaml           # infrastructure pack
```

## Quick start

Put a document in `.arniko/checks/` at the root of the repository you scan.

```yaml
version: arniko.check/1
id: acme/no-wildcard-action
name: IAM policy grants a wildcard action
severity: high
confidence: high
description: A statement that allows '*' lets the principal do anything the account can do.
remediation: Name the actions the workload needs.
targets:
  include: ["**/*.tf"]
match:
  all:
    - kind: text
      pattern: 'Action\s*=\s*"\*"'
examples:
  - name: wildcard-policy
    files:
      main.tf: |
        resource "aws_iam_policy" "admin" {
          policy = <<POLICY
          { Action = "*" }
          POLICY
        }
    expect:
      - file: main.tf
        line: 3
  - name: named-actions
    files:
      main.tf: |
        resource "aws_iam_policy" "read" {
          policy = <<POLICY
          { Action = "s3:GetObject" }
          POLICY
        }
    expect: []
```

Then prove it, and run it:

```
arniko check test .arniko/checks
arniko check run .arniko/checks --target .
arniko scan --target . --tools custom
```

`arniko scan` reads `.arniko/checks` by default. Set `ARNIKO_CHECKS` or the
`dir` option to move the bundle.

## The document format

`version` must be `arniko.check/1`. A version this build does not implement is
refused with the version named. An unrecognised version is never ignored, because
an ignored check looks exactly like a check that ran and found nothing.

Every key is strict. A misspelt key is an error, not a field that is quietly
dropped.

| Key | Meaning |
| --- | --- |
| `id` | Stable identifier. Lowercase letters, digits and `. _ / -`. Appears as `ruleId` on every finding. |
| `name` | The finding's title. |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `confidence` | Optional. `low`, `medium` or `high`. |
| `description` | What the finding means. Shown in reports. |
| `remediation` | Optional. What to do about it. |
| `cwe`, `owasp` | Optional labels. A CWE is written `CWE-89`. |
| `references` | Optional list of URLs. |
| `metadata` | Optional free-form labels. Experimental. |
| `targets.include` | Glob patterns naming the files the check reads. Required. |
| `targets.exclude` | Optional glob patterns removed from the set. |
| `paths.include` | Optional glob patterns that narrow `targets.include` for this check alone. |
| `paths.exclude` | Optional glob patterns removed from this check's set. |
| `match.all` | Conditions that must all hold. |
| `match.any` | Conditions of which at least one must hold. |
| `examples` | Fixtures the harness runs. See [Proving a check](#proving-a-check). |

A check needs at least one condition. Conditions combine per file: every condition
in `match.all` and at least one in `match.any` must hit the same file before that
file is reported. Every condition in a text check is a text condition; a
document-shaped check is an infrastructure pack, below.

### Globs

`**` crosses directories. `*` and `?` stay inside one path segment. `{a,b}` is one
alternation and `[abc]` is a character class. A pattern with no `/` matches a file
name at any depth, so `*.tf` means `**/*.tf`.

### Text conditions

```yaml
match:
  all:
    - kind: text
      pattern: 'eval\s*\('
      flags: i
      multiline: false
```

`pattern` is a JavaScript regular expression. `flags` accepts `i`, `m`, `s` and
`u`. `multiline: true` matches against the whole file instead of one line at a
time, and the finding lands on the line where the match starts. A pattern that
does not compile fails when the bundle loads.

A text condition may set `captures: true` to opt into display-bound capture
rendering. The finding title then substitutes each `$NAME` with the text
matched by the named regex group `(?<NAME>...)` of the matched condition; `$$`
writes a literal dollar. The substituted text is redacted and the title is
bounded to 200 characters, while the evidence line stays the raw matched line.
`captures` never changes which files match or which condition fires. A capture
condition that declares no named group fails when the bundle loads, and so
does a `$NAME` in the title that no capture-enabled condition binds. An
optional named group that did not participate fails the check naming the file
and the capture. A title with no capture-enabled condition keeps `$NAME` and
`$$` literal.

The file set comes from `targets.include`. A `paths` block narrows it for this
check alone: a file must match `targets.include` and, when `paths.include` is
given, `paths.include` too, and `paths.exclude` removes files from the set. At
least one of `paths.include` and `paths.exclude` is required; an unknown key is
refused and a glob that does not compile fails when the bundle loads. Unlike the
CLI's `--include` and `--exclude`, which scope the whole scan, `paths` applies to
one check.

### Rule collections

A rule collection is one YAML or JSON document holding several rules under a
top-level `rules` key. Each rule sits immediately below that key:

```yaml
version: arniko.rules/1
rules:
  - id: acme/no-eval-call
    message: eval() runs its argument as code
    severity: high
    languages: [python]
    match:
      all:
        - kind: text
          pattern: 'eval\s*\('
```

| Key | Meaning |
| --- | --- |
| `min-version`, `max-version` | Optional top-level strict SemVer bounds on the **Arniko package version**, both inclusive. |
| `id` | Stable identifier, unique in the bundle. Appears as `ruleId` on every finding. |
| `message` | The finding's title. Required. |
| `severity` | Author-assigned: `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. The older `ERROR`, `WARNING` and `INFO` spellings remain accepted and map to `high`, `medium` and `low`; native lowercase `critical`, `high`, `medium`, `low` and `info` are also accepted. A mixed-case or unknown severity is refused with the accepted spellings named; a non-string severity is refused at the same path. |
| `languages` | One or more native languages the rule reads: `python`, `javascript`, `typescript`, `java`, `go`, `ruby`, `php`, `kotlin`, `scala`, `c`, `cpp`, `csharp`, `swift`, `rust`, `bash`, `lua`. Aliases such as `py`, `js`, `ts`, `golang`, `c++`, `c#`, `rs` and `sh` are accepted. |
| `match` | Native text conditions, the same `all`/`any` shape a check document uses. |
| `paths` | Optional `paths.include` / `paths.exclude` globs that narrow the rule's own file set after language selection. Same shape and glob dialect as a check document's `paths`; at least one is required, an unknown key is refused, and a glob that does not compile fails at load. |
| `description`, `remediation`, `cwe`, `owasp`, `references`, `examples` | Optional, as in a check document. |
| `metadata` | Optional plain map of opaque author data: strings, booleans, finite numbers, null, arrays and nested plain maps. Keys are copied recursively in sorted order. |

### Nested metadata limits (SEM-RULE-030)

`metadata` is authoring data only: it never alters file selection, language or
finding state, and only the separately configured `likelihood` and `impact`
entries feed computed severity. Entries and retained containers share a per-rule
allowance of 1,024: one per container, including the root map, plus one per own
property or reserved array entry. Independently, no more than 16 containers may
be retained, including the root; alias reuse is charged for each occurrence.
Keys are
limited to 256 UTF-8 bytes; `__proto__`, `constructor` and `prototype` are
refused. Every nested map is copied into a null-prototype object so input keys
are never looked up through a prototype; keys are recursively sorted without
expanding dotted keys. Arrays retain their order. Proxy descriptor keys must
agree across observations, and a revoked Proxy fails at its precise path.

Cycles, sparse arrays, accessor properties, symbols, host objects and non-finite
numbers (including `.inf` or a YAML overflow) fail the whole collection. The
issue names its source and the exact `rules.N` path. Non-enumerable properties
are not copied silently either. Collection-level `paths` and display capture are separate `src/extensions` contracts.

The severity is the rule author's assignment, not the platform's risk or
reachability rating: a finding from a rule collection enters the contract as
`present` with `scanner_output` support whatever severity the rule names.

#### Computed severity from configured inputs

`severity: computed` requires both `metadata.likelihood` and `metadata.impact`,
each exactly `low`, `medium` or `high`. The pair may also replace the severity
field; omitting severity without any computed input remains an error. Existing
literal spellings are unchanged, and neither input may accompany a literal.

| Likelihood | low impact | medium impact | high impact |
| --- | --- | --- | --- |
| low | low | low | medium |
| medium | low | medium | high |
| high | medium | high | critical |

```yaml
severity: computed
metadata:
  likelihood: high
  impact: high
  description: Rule-specific context supplied by the author.
```

A missing, incomplete or unknown pair is a collection issue, never a default or
a silently literal severity. A conflict stops every rule in the collection from
running. For a computed rule without a `description`, a non-empty
`metadata.description` of at most 16,384 UTF-8 bytes is the fallback; an
explicit rule description wins. `arniko.check/1` retains literal severity and
its required description. General native and check metadata codecs are
unchanged, including their refusal of unsupported value shapes.

Likelihood and impact are configured rule-author inputs, not independent
platform measurements. The result is not a risk or reachability rating: a
finding from a rule collection enters the contract as `present` with
`scanner_output` support whatever severity the rule names.

A collection may bound the **Arniko version it requires** with top-level
`min-version` and `max-version` fields. Both are optional; a bounded collection
still requires `version: arniko.rules/1`.

```yaml
version: arniko.rules/1
min-version: 0.3.0
max-version: 1.0.0
rules:
  - id: acme/no-eval-call
    message: eval() runs its argument as code
    severity: high
    languages: [python]
    match:
      all:
        - kind: text
          pattern: 'eval\s*\('
```

Each bound is one strict SemVer version: `0.3.0`, `1.0.0-rc.1`, or with build
metadata such as `1.0.0+build.2`. Prefixes such as `v`, ranges such as `>=`,
and leading or trailing whitespace are rejected. A numeric prerelease cannot
have a leading zero. Build metadata does not affect precedence. Both endpoints
are inclusive: `min-version: 0.3.0` accepts Arniko 0.3.0 and `max-version:
1.0.0` accepts Arniko 1.0.0. An interval whose minimum follows its maximum is
rejected.

The comparison uses the installed Arniko version from `package.json`, resolved
relative to the module in both the source and emitted package layouts. An
unreadable manifest or a version that is missing or not strict SemVer is
unknown and cannot satisfy a bound; an unbounded collection does not need this
lookup. No environment flag or external-engine version changes this comparison.
These bounds do not claim compatibility with another engine's rule semantics or
native implementation.

`parseRuleCollection` retains the bounds without requiring information about
one installation. `loadCheckSet` evaluates them, returning an issue naming the
collection and offending field. An out-of-range or unevaluable collection loads
no rules; the issue fails `check lint`, `test`, `list --json` and `run`, and
prevents any scan findings from being reported. The human-readable `check list`
reports loaded checks but not set issues, and returns success when at least one
valid check loads. `loadCheckSet(target, { arnikoVersion })`
injects a version for deterministic module tests. An explicitly
empty or null injected version is unknown, not a request to use the package
default. Programmatic load failures and exit-code behaviour are described in
[Errors](#errors).

A rule collection is a native document, not an import of another engine's rule
format. Structural pattern syntax (`pattern`, `patterns`, `pattern-either`,
`pattern-regex`, metavariable constraints, `mode`, `fix`) is refused with the key
named rather than converted into a text match. A rule selects the files whose
native language is one of its `languages`; a target with no such file is
`skipped`, never clean. A rule's `paths` block narrows that set further: a file
must match the rule's language extensions and, when `paths.include` is given,
`paths.include` too; `paths.exclude` removes files. A slashless pattern matches a
file name at any depth, a pattern with `/` anchors at the target, `**` crosses
directories, `{a,b}` alternates and `[abc]` is a character class. `paths` never
widens language selection or the CLI's target selection, and a rule scope that
selects no file is `skipped` with the language and paths named. A language this build has no native parser for is
refused with the supported languages named. A collection is read from the local
bundle only; nothing fetches a rule from a registry or a URL. `arniko check
lint`, `test`, `list` and `run` read `*.rules.yaml` and `*.rules.json`; a
collection that does not validate fails the whole bundle.

A rule collection rule reads each selected file with the native parser for its
declared language. A parser that cannot be loaded fails the check naming the
language, and a selected file that does not parse as the declared language fails
the check with `parse_error` naming the file; neither is skipped or reported as
no findings. The native parser proves the file is readable as that language; it
does not narrow a text condition to code. A text condition reads the file's
text, so a match inside a comment or a string is still a match, and
interpolation, scopes and import aliases are not resolved. Language identity
follows the native extension map: `.tsx` and `.mts` are TypeScript, `.h` is C++,
`.kts` is Kotlin, and `.rake` and `.ru` are Ruby.

A rule may name more than one language. Each language member is dispatched and
accounted for separately. The check outcome carries a `members` list with one
entry per declared language: `language`, `status`, `reason`, `examined` and
`findings`. A member that had no file to read or failed is never hidden behind
another member's answer.

A member with no file of its language is `skipped` and named in the check's
reason. A member whose parser cannot be loaded or whose file does not parse
fails the rule naming the member. The findings the other members established
are still reported.

A rule that names a language this build does not read, an empty list, an
unknown name or the same language twice is refused as a whole. Nothing falls
back to another engine.

### Infrastructure checks

A text pattern cannot see that an S3 bucket's ACL is public, and it cannot tell a
Terraform variable from a string. Infrastructure checks are a separate document
kind: `*.iac.yaml`, in the format the shipped pack uses at `rules/iac/`.

```yaml
checks:
  - id: ACME_PUBLIC_BUCKET_ACL
    name: S3 bucket grants public read through its ACL
    framework: terraform
    severity: high
    category: GENERAL_SECURITY
    resource_types: [aws_s3_bucket]
    definition:
      cond_type: attribute
      attribute: acl
      operator: not_equals
      value: public-read
examples:
  - check: ACME_PUBLIC_BUCKET_ACL
    name: public-acl
    files:
      main.tf: |
        resource "aws_s3_bucket" "logs" {
          bucket = "logs"
          acl    = "public-read"
        }
    expect:
      - file: main.tf
        line: 1
  - check: ACME_PUBLIC_BUCKET_ACL
    name: private-acl
    files:
      main.tf: |
        resource "aws_s3_bucket" "logs" {
          bucket = "logs"
          acl    = "private"
        }
    expect: []
```

Two rules to know, because they differ from the attributed policy format:

- **The definition states what compliance looks like.** A resource fails when the
  definition does not hold. To catch a violation, write the secure condition, or
  wrap the violating one in `not`. The example above says "the ACL is not
  `public-read`", so a public bucket fails.
- **An unresolved value is `unknown`, never a pass.** `acl = var.acl` cannot be
  judged from the file. That resource is counted as undecided and named in the
  result. A check whose every decision is unresolved is reported `skipped` with
  the reason, not `completed`.

The condition vocabulary — `cond_type`, `attribute`, `connection`, `filter`, and
the operators — belongs to `src/iac`. Read `rules/iac/` for real checks and
`docs/iac-coverage.md` for what the shipped pack covers. This SDK adds the
`examples` block and the mapping into the scan result; it does not add a second
parser for the same language.

## Plugins

A plugin is a module whose default export is a check. Register it with
`defineCheck`, which validates the shape when the module loads.

```ts
import { defineCheck } from '@dirgha/arniko/extensions';

export default defineCheck({
  id: 'acme/tenant-id-in-log',
  name: 'Tenant id written to the log',
  severity: 'medium',
  sdk: '^1.0.0',
  description: 'A log line carrying a tenant id leaks one customer into another tenant\'s logs.',
  async run(ctx) {
    for (const file of await ctx.files.glob('src/**/*.ts')) {
      const lines = (await ctx.files.read(file)).split('\n');
      lines.forEach((line, index) => {
        if (/log\./.test(line) && /tenantId/.test(line)) {
          ctx.report({ file, line: index + 1, evidence: line.trim() });
        }
      });
    }
  },
  examples: [
    {
      name: 'leaks-the-tenant',
      files: { 'src/log.ts': 'const a = 1;\nlog.info({ tenantId });\n' },
      expect: [{ file: 'src/log.ts', line: 2 }],
    },
    {
      name: 'logs-nothing-sensitive',
      files: { 'src/log.ts': 'const a = 1;\n' },
      expect: [],
    },
  ],
});
```

`defineCheck` returns the definition it validated. It throws
`PluginLoadError` for a malformed object, and `IncompatibleSdkError` when `sdk`
excludes this SDK. A plugin file is named `*.check.mjs` or `*.check.js`.

### The context

| Member | What it does |
| --- | --- |
| `ctx.files.read(path)` | Reads a file and records the read. Throws when the file is missing, past 4 MiB, or binary. |
| `ctx.files.exists(path)` | Answers whether a file exists. Does not count as a read. |
| `ctx.files.glob(pattern)` | Lists the files matching one glob, relative to the target. |
| `ctx.report(finding)` | Adds a finding: `file`, `line`, and optionally `message`, `evidence`, `severity`. |
| `ctx.log(message)` | Writes to stderr when `ARNIKO_LOG_LEVEL=debug`, and is silent otherwise. Not part of the report. |

### What the runtime enforces

Four rules, and each one closes the defect this project keeps finding: a check
answering from a value it never read.

1. **A clean answer needs a read.** A plugin that reports nothing without reading
   a file is `failed`, with the reason "the check reported nothing without reading
   a file, so it did not look".
2. **A finding points at a line inside a file the check read.** A finding for a
   path the run did not open, or for a line past the end of that file, is
   `failed`. Evidence means you opened it and the line is there.
3. **A failure is visible.** A plugin that throws is `failed` with its message. A
   plugin that runs past 30 seconds is `failed` with `timeout`. Neither is a clean
   result.
4. **Nothing to look at is a skip.** A plugin whose own `glob` calls matched no
   file is `skipped`, with the patterns named. That is different from the failure
   above, and the scan result keeps the distinction.

A check's finding enters the contract as `present`, with `scanner_output` as its
support. That is the state a scanner can support, and a check cannot set a
stronger one: a check has no path and no executed proof to offer.

The scan may still move the finding afterwards, exactly as it does for every other
scanner. If the code graph finds an entry point reaching the flagged line, the
finding becomes `reachable` with that path recorded. If there is no graph, or the
line is not in a function the graph indexed, it becomes `unknown` with
`unanalysed` and the reason. Both are the graph's evidence, not the check's, and
the contract names which.

## Compatibility contract

The SDK version is `1.0.0`. It ships as `@dirgha/arniko/extensions`. Print the
machine-readable statement with `arniko check sdk --json`.

A minor release keeps working: every field in the table above, the plugin entry
point, the context methods, and the outcome vocabulary. A minor release may add
optional fields, operators and context methods. Removing a field or changing what
one means is a major release.

A plugin states the range it was written against:

```ts
sdk: '^1.0.0'          // 1.x, not 2.x
sdk: '>=1.0.0 <2.0.0'  // the same promise, spelled out
```

A range that excludes the running SDK is refused at load. A range that cannot be
read is refused too, because a typo must not turn into a check that silently never
runs.

A bare or partial version names a line, as npm reads it. `1` means 1.x and `1.2`
means 1.2.x. Only a full `1.2.3` names one build. Deprecated fields stay readable for two minor releases before removal, and
`compatibilityStatement()` lists them.

## Proving a check

A check is proven by fixtures, not by hope. `arniko check test` runs every example
and fails on any of these:

- The check did not fire on an example that expects a finding.
- The check fired on a clean example.
- The finding landed on a different line from the one expected.
- The check failed, skipped or crashed on an example. A broken check is never
  scored as a passing one.
- A clean example was answered without reading a file.
- The check has no vulnerable example, no clean example, or no examples at all.

That last rule is the important one. A check with one example cannot tell
detection from an always-firing rule, and a check with none proves nothing.

```
$ arniko check test .arniko/checks
ok    acme/no-wildcard-action :: wildcard-policy (fires on vulnerable)
ok    acme/no-wildcard-action :: named-actions (quiet on clean)
2 example(s) passed.
```

Exit codes: `0` when every example passes, `1` when anything fails, `2` for a
usage error. Run it in CI in one step:

```
arniko check lint .arniko/checks && arniko check test .arniko/checks
```

`lint` reports every document that does not validate and does not run a check.
It does import a plugin module, because importing is the only way to validate one,
so a module's top-level code runs. Keep a plugin's work inside `run`.

`test` fails when a bundle holds no check, so a mistyped path cannot pass as a
green run. A pack file fails `lint` on an operator the engine does not implement,
which is how a misspelt operator stops being a check that silently passes.

### What a scan reports

`arniko scan --tools custom` runs the bundle as one scanner named `custom`.
`--all` includes it, so a repository with a bundle runs its own checks in every
full scan. With no bundle, the scanner is `skipped` and the row names the path it
looked in.

The result keeps three states apart:

- `completed` with findings: the checks that ran found these.
- `completed` with none: the checks read the tree and found nothing. The count of
  files read is in the result, and the row names any file that was skipped or any
  decision that was unresolved.
- `skipped`: no file matched the checks' patterns, or no bundle exists. The reason
  names the pattern or the path.

A bundle with a document that does not validate is `failed`, and the issues are
named. Arniko does not run half a policy and present it as the whole of it.

## Where the ideas came from

The infrastructure pack format is Arniko's own engine, already at `src/iac`, and
this SDK reuses it rather than copying it. Its condition vocabulary follows
the Apache-2.0 YAML policy format attributed in `NOTICE`: `cond_type`,
`resource_types` and the operator names. The vocabulary is adopted with that
attribution. One deliberate difference: that format's definition states the
failing condition, and this one states the compliant one.

The text-condition shape follows a peer rule format (attributed in `NOTICE`):
`id`, `message`, `severity`, `languages` and `patterns`. That format's community
rules are under a source-available licence rather than a permissive one, and the
engine is LGPL-2.1. Arniko therefore adopts the shape as behaviour and
reimplements it; no upstream rule text or code is copied. Arniko already invokes
the compatible engine as a separate process, which is how that licence is
honoured.

## Limits, stated plainly

- A text check has no AST matcher, so it cannot ask about data flow. A peer SAST
  engine remains the tool for that.
- An infrastructure check reaches the resources the readers in `src/iac` parse.
  Anything outside them is matched as text.
- A file past 4 MiB, or a target past 50,000 files, stops the check with an error.
  Arniko does not report a truncated read as a complete one.
- The harness writes fixtures to a temporary directory. It runs each example in
  isolation, so one example cannot see another's files.
