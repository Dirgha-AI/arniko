# `src/autofix/` — the patch engine

## Purpose

Turn a finding into a patch, or into a recorded reason why there is no patch.
The engine parses the file the finding names, walks the parse tree, and rewrites
one construct when the replacement is unambiguous. Each patch carries a unified
diff, the scanner's rule and the recipe that made the edit.

Two models shaped it. Semgrep's rule-defined fix attaches a replacement to a
detection, and its own engine builds that replacement from a tree rather than
from text. OpenRewrite's recipes add a precondition, a patch produced by diffing
the old tree with the new one, and idempotence. Neither is copied; both are read
for behaviour.

## Invariants

- **Nothing is patched that did not parse.** `source.ts` rejects a tree with an
  `ERROR` or a missing node, and `index.ts` re-parses every patched file before
  it becomes a patch. A file that fails either check is `unparsed` or
  `rejected`, and `AutofixReport.complete` is false.
- **Every finding gets exactly one status.** `patched` is the only one with a
  diff. `declined` and `site-not-found` are answers about code a recipe read.
  `no-recipe`, `unparsed`, `unsupported-language`, `not-located`,
  `file-unreadable` and `rejected` mean nothing read the site. All six are gaps,
  they are listed in `gaps`, and each carries a reason.
- **A refusal is a decision, not an absence.** A recipe that recognises a site
  and will not rewrite it returns a `decline` sentence. The cases are
  `pickle.loads`, an `unserialize` method on a receiver the file does not bind
  to node-serialize, a digest over a password, a legacy cipher, two literals
  that would share one environment variable, an f-string secret, a string
  command for `shell=True`, and `mktemp` assigned to an attribute or sharing its
  line with another statement.
- **Edits are string ranges on the original source.** A tree-sitter position is
  a UTF-16 code-unit column, not a byte column, so both sides count the same
  unit. Mixing them corrupts any line with a non-ASCII character before the
  edit, and the result usually still parses.
- **One file, one patch.** Two findings in one file merge into one diff, and a
  file spelled two ways is one file. Edits that overlap: the first in input
  order lands and the later one is `rejected` with the collision named.
- **A recipe is idempotent.** Running it over patched text finds nothing.
- **A patch that adds a read from the environment records the variable**, in
  `appliedBy[].requiresEnvironmentVariable`, so a caller can print the follow-up.
- **The diff is a diff.** It carries `\ No newline at end of file` when either
  side needs it, and `tests/autofix` applies it with `git apply`.

## Tests

```bash
pnpm vitest run tests/autofix
```

Each class has a vulnerable fixture and a corrected twin under
`tests/autofix/fixtures`. The vulnerable file must produce a patch, and the
patched text must hold no site the recipe recognises. The twin must produce no
patch and must be left byte-identical. Twenty-three mutations of the engine and
the recipes each fail at least one test, so each guard has a test that reaches it.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a tool that breaks
quietly and reads as a clean result, and a fixer that could not parse a file and
said "nothing to do" is that failure in its purest form.

## Never

- Never patch a file the grammar reported an error in, or a language with no
  parser.
- Never report a file as clean because a recipe did not match. That is
  `site-not-found`, and it says the recipes do not know the site.
- Never add a recipe that changes behaviour without a `decline` path for the
  sites it cannot decide.
- Never write a patch without re-parsing the result.
- Never let `complete` be true when a finding went unread.
