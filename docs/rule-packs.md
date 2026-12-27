# Rule packs

A rule pack is one YAML file in Opengrep's rule format with two comment lines
above the rules. `arniko rules test` runs every rule in it against fixtures it
ships with, and fails the run when a rule does not do what it claims.

```
# pack: arniko-python-web
# version: 1.0.0
rules:
  - id: arniko.path-traversal.python
    languages: [python]
    ...
```

`# pack:` is the id a finding cites. `# version:` is what changes when a rule
changes. Both are comments, so Opengrep reads the file as an ordinary ruleset.
The command finds packs by the header, which is how it works in a repository it
has never seen.

## Fixtures

Every rule needs a directory named for it, with three kinds of file inside.

```
fixtures/
  path-traversal/
    vulnerable/  a defect the rule must report
    safe/        the same code with the weakness removed, which it must not
    negative/    code that looks wrong and is not, which nothing may report
```

`safe` catches a rule that fires on the fix. `negative` catches a rule that is a
grep with a severity: a string that names a weak algorithm, a request value that
is only compared and never passed on.

The directory name comes from the rule id. The default is the last segment, so
`arniko-crypto.ecb-cipher` reads `fixtures/ecb-cipher/`. Ids shaped
`namespace.class.language` end in the language, so those packs declare
`# fixture-name: class` and the second segment names the directory instead.

Two more header lines are optional.

| Line | Default | Meaning |
| --- | --- | --- |
| `# fixtures: <dir>` | `fixtures` beside the pack | Where the fixture directories are |
| `# fixture-name: rule\|class` | `rule` | Which segment of the id names the directory |

A directory with no non-empty file is not a fixture. An empty `safe/` file
satisfies every assertion written against it and tests nothing, so it is
reported as missing.

## Inline annotations

A rule repository can carry its tests as comments in the source file. `arniko rules test`
reads them as a second kind of test beside the fixture directories.

```python
# ruleid: use-sys-exit
exit(1)

# ok: use-sys-exit
sys.exit(1)

# todoruleid: use-sys-exit
print("not a call")
```

| Annotation | Meaning |
| --- | --- |
| `ruleid:` | The rule must fire on the next code line |
| `ok:` | The rule must stay silent on the next code line |
| `todoruleid:` | The rule is expected to fire later; either answer is tolerated |
| `todook:` | The rule is expected to stay silent later; either answer is tolerated |

An annotation applies to the next line that is not blank and not another annotation.
A trailing annotation on a code line applies to that line.
A comment counts only when the annotation starts the comment, so prose that mentions `ruleid:` is not a test.
One annotation can name several rules, separated by commas.

A file named `<name>.fixed.<ext>` beside the test file holds the text the rule's own `fix:` must produce.
The command applies the engine's fixes to the test file and compares the result with the fixed file.
A fixed file with no fix from the engine is `no-fix`.
A different result is `mismatch` and names the first line that differs.

The command finds annotated files named after the pack (`<pack-stem>.<ext>`, `<pack-stem>.test.<ext>`) and under a `tests/` directory beside the pack.
Pass `--annotations <path>` to read every annotated file under another file or directory.

Annotations are additive. A pack with fixture directories runs both kinds of test.
A pack with annotations and no fixture directory is tested by its annotations alone, and the missing directory is not reported as a fault.
A rule that no annotation names is `untested`.

The run reports annotation totals in the table and in JSON:

```
Annotations: 3 of 4 checks passed, 1 failed, 0 todo; 1 of 1 fix tests matched.
```

## Validating rule files

`arniko rules validate [path]` checks rule files without running the engine. It
checks the YAML, the pack header when one is present, the rule ids, and the
fields every rule needs: languages, a message, a severity and at least one
pattern (or both taint sources and sinks for a taint rule).

```bash
arniko rules validate rules/agentic
arniko rules validate rules/my-pack.yml --format json
```

A plain ruleset with no `# pack:` header is valid on its own; the header is what
makes a pack citable, not what makes a rule file readable. A directory is
searched for packs and plain rulesets. The JSON report carries the schema
`arniko.rules-validate/1`, the status, the packs and the totals.

| Exit code | Meaning |
| --- | --- |
| 0 | Every rule file is valid |
| 1 | A rule file has a problem, named in the output |
| 2 | No rule file was found |

## What a rule's verdict means

The command runs Opengrep once per pack over a copy of the fixture tree. A copy,
because Opengrep skips `tests/` and `vendor/` by default, and a fixture tree
under either is read as nothing with no error to show for it.

Each rule gets one of six states.

| State | Meaning |
| --- | --- |
| `pass` | A finding landed in its own `vulnerable/` file, the engine read that file, and that rule fired on no `safe/` or `negative/` file |
| `never-fires` | Its vulnerable file produced nothing from it |
| `false-positive` | It fired on a file that has to stay silent, its own or a neighbour's |
| `not-read` | The engine never read its fixture, so its silence there is not an answer |
| `untested` | A fixture kind is missing or empty, so the question cannot be asked |
| `unmeasured` | The engine did not report on this pack at all |

A rule that fires on a neighbour's `safe/` file fails as `false-positive`. The pack fails either way, and the failure is filed against the rule that fired rather than the rule that owns the file.

`not-read` is the state that keeps this honest. A fixture written as `.txt`, or
in an extension the engine does not claim, produces no error and no finding. A
harness that counted findings would pass it.

The run also fails on five things that are not a rule's behaviour. A pack can carry no id or version. A rules file can carry no pack header at all. A fixture directory can go unclaimed.

Two rules can name one fixture directory, and two packs can share one fixture root. A file only counts as a pack missing its header if it parses as rules: a Kubernetes `Role` carries a top-level `rules:` key and is not reported.

## Coverage

Coverage is the share of a pack's rules that passed. It is reported per pack and
for the run.

```
pack                   version  rules  passed  never-fires  false-positive  not-read  untested  unmeasured  coverage
arniko-python-web      1.0.0       12      12            0               0         0         0           0   100.0%
arniko-crypto-java     1.0.0        8       6            2               0         0         0           0    75.0%
```

A pack that declares no rules reports `0 of 0` and fails. A pack the engine
never reported on shows `—` and its rules are `unmeasured`, because a zero
nobody measured is not a coverage figure.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every rule fired where it should and nowhere else |
| 1 | A rule failed its fixtures, or a pack has a fault to fix |
| 2 | Nothing was measured: no pack found, no engine, or no report from the engine |

The split between 1 and 2 is the point of the command. A pipeline reads 2 as
"this proves nothing", never as a pass.

## In a repository of your own

Add the two header lines to a rules file, and put a fixture triple under
`fixtures/` for each rule. Then:

```
npx @dirgha/arniko rules test
npx @dirgha/arniko rules test rules/my-pack.yml --format json
```

The first form searches the directory for packs. The second tests one file and
writes a JSON document with the status, the packs and the totals for a pipeline
to read.

Arniko needs Opengrep 2.0.0 on `PATH`. Without it the command exits 2 and says
so. It never reports a rule as passing because it could not run.

## Decisions behind it

Three records carry the evidence. [0021](decisions/0021-a-rule-verdict-is-not-the-engines.md)
says why the verdict is not the engine's own `test` subcommand. [0022](decisions/0022-an-unread-fixture-is-not-silence.md)
says why a rule with an unread fixture fails. [0036](decisions/0036-inline-annotations-are-a-second-way-to-test-a-rule.md)
says why inline annotations sit beside the fixture directories.

## What this is not

This is not a score against a vulnerable-code corpus. It answers whether a rule
does what its author says: fires on the defect, stays silent on the fix and on
the near-miss. Recall and precision over OWASP Benchmark and similar suites are
the suite harness's job, and they need a labelled corpus this command does not
ask for.
