# Autofix

Autofix turns some findings into patches. It reads the file a finding names,
parses it, and rewrites one construct when the replacement is unambiguous. Every
patch carries a unified diff, the rule that produced it, and the recipe that made
the edit.

The engine is `src/autofix`. It runs in process and needs no network.

## What it will and will not rewrite

Five classes have a recipe today. Each one fixes a narrow shape and refuses the
rest, because a rewrite that changes behaviour is worse than a finding.

| Class | Fix | Refused |
| --- | --- | --- |
| Unsafe deserialisation (CWE-502) | `yaml.load` → `yaml.safe_load`; node-serialize `unserialize` → `JSON.parse` | `pickle.loads` and its family, whose stored bytes keep their format; an `unserialize` method on a receiver the file does not bind to node-serialize |
| Weak hash (CWE-327, CWE-328) | `md5`, `md4`, `sha1` → `sha256` in the same constructor | a digest over a password, which needs a KDF; a legacy cipher, which needs a migration |
| Hardcoded credential (CWE-798) | the literal → `os.environ["ARNIKO_X"]` or `process.env.ARNIKO_X` | a value assembled from literals, a placeholder, two literals on one variable name |
| Shell invocation (CWE-78) | `shell=True` removed where the command is already an argument list | a string command, which needs a split the recipe will not guess |
| Insecure temporary file (CWE-377) | `tempfile.mktemp` → `tempfile.mkstemp`, with the descriptor closed | a fixed path under `/tmp`, which needs the caller restructured; `mktemp` assigned to an attribute or shared with another statement on one line |

## The statuses

Every finding gets exactly one status. Only `patched` carries a diff.

- `patched` — a patch was produced and the patched source parsed again.
- `declined` — a recipe read the site and refused it. `reason` says why.
- `site-not-found` — a recipe covers the class and matched nothing at the reported line.
- `no-recipe` — nothing claims this rule id or CWE.
- `unsupported-language` — no parser or no recipe for this file's language.
- `unparsed` — the grammar reported a syntax error. Nothing was patched.
- `not-located` — the finding names no file, or no line.
- `file-unreadable` — the file could not be read.
- `rejected` — the edits collided, or the patched source did not parse.

`AutofixReport.complete` is false for `unparsed`, `unsupported-language`,
`not-located`, `file-unreadable`, `rejected` and `no-recipe`. Each one means no
engine read that site, and `gaps` lists them with the reason. A report that said
complete while carrying a `no-recipe` finding would claim a check nobody ran.

`declined` and `site-not-found` do leave `complete` true. In both cases a recipe
read the file and gave an answer about the line.

## Offsets

Positions are JavaScript string indices, because that is what the tree-sitter
binding counts. Its `column` is a UTF-16 code-unit index into the parsed text.
Adding it to a byte line start edits the wrong place on any line with a
non-ASCII character before the code, and the result usually still parses. One
unit on both sides is the rule.

## Known limits

`importsOs` reads module-level imports only. A function that rebinds `os` to
something else shadows the module, and an inserted `os.environ[...]` inside that
function would not reach it. The patch is still the right change; the read needs
a person to check the scope.

## Rule-defined local fixes

A rule document can carry its own fix. `--fix-rules <file>` names a YAML or JSON
rule document with a `rules` list; each entry may carry `fix` or `fix-regex`.
`--autofix` applies those replacements to the target files; `--no-autofix`
negates it and the default is off. `fix` is a literal replacement for the
finding's line span: from the finding's column (column 1 when the contract
records none) to the end of the line, so a line-level fix replaces the rest of
that line. A `$` in `fix` has no special meaning. `fix-regex` applies a regular
expression to the same span, with `$1`, `$&` and `$NN` group references and an
optional `count`.

Every finding gets one outcome: `patched`, `no-rule`, `not-located`,
`file-unreadable`, `declined` or `rejected`. An edit is applied only when it
changes the text, does not overlap another fix in the same file, and the patched
source parses again. A language with no parser is rejected rather than patched
blind. The report still describes the scan that ran; the fix summary goes to
stderr, and a fresh scan is needed to confirm the repair.

## Where the model comes from

A peer scanner's rule-defined fix attaches a replacement to a detection. Its own
engine replaced text substitution with a parse tree, because
`do_something_risky(, secure=True, 5)` is not Python. The comma handling in
`removalRangeFor` exists for that reason.

OpenRewrite's recipes supply three properties this engine keeps. A recipe names
a precondition, so it never runs on a file it cannot read. A patch is produced by
diffing the old tree with the new one. A recipe is idempotent and never mutates
its input.

## Calling it

```ts
import { autofixFindings } from '../src/autofix/index.js';

const report = await autofixFindings(findings, { root: '/repo', write: false });
for (const patch of report.patches) console.log(patch.diff);
```

`write` is false by default. With `write: true` the engine writes each patched
file and sets `patch.written`.

## Tests

`tests/autofix` holds a vulnerable fixture and a corrected twin for each class. The vulnerable file must produce a patch, and the patched text must hold no site the recipe recognises. The twin must produce no patch. The refusals are asserted on their reasons.

Two tests apply the diff with `git apply`, so the format is checked by git rather than by the engine that wrote it.
