# `src/rules/` — a rule pack tested against its own fixtures

## Purpose

`arniko rules test` runs every rule in a pack against the fixtures beside it and
fails when a rule fires nowhere, fires on a file that has to stay silent, or was
never read. `validate.ts` is the configuration check behind `arniko scan
--validate`: it parses rule YAML, requires a top-level `rules` list, checks the
fields the engine needs (`id`, `message`, `severity`, `languages`, a pattern
key), and lints duplicate rule ids across files and duplicate patterns inside a
rule. It checks configuration, not match recall, and starts no scanner. It finds packs by the `# pack:` header they declare, so it works in a
repository it has never seen. `docs/rule-packs.md` is the contract a pack author
reads; `docs/decisions/0019` and `0020` are why the verdict is ours and why an
unread fixture is not silence.

## Invariants

- **Six states, and none of them is an absence.** `pass`, `never-fires`,
  `false-positive`, `not-read`, `untested`, `unmeasured`. A rule is `pass` only
  when a finding landed in its own `vulnerable/` file, the engine read that file,
  and the rule fired on no `safe/` or `negative/` file.
- **`not-read` before `never-fires`.** The engine's `paths.scanned` is compared
  against the fixture files this module expects, because a fixture in an extension
  the engine skips has the same finding count as a clean one. A directory that
  cannot be opened reaches the same state.
- **Exit 2 means nothing was measured.** Exit 1 is a rule or pack at fault, exit 0
  is every rule measured and passing. A pipeline reads 2 as "this proves nothing",
  and no code path may return 0 having tested nothing.
- **The engine's own `test` subcommand is not used.** It exits 0 on a tree it
  found no annotations in. See `docs/decisions/0019`.
- **The fixture tree is copied, file by file, outside the repository.** Opengrep
  skips `tests/` and `vendor/`, and `cpSync` on a directory it cannot open ends the
  process.
- **Discovery reads the shape of a document, not the word `rules`.** A Kubernetes
  `Role` carries a top-level `rules:` key, and a `# pack:` file holding `checks:`
  is Arniko's IaC format, which this command names and does not test.

## Tests

`tests/rules/` — `pack`, `fixtures`, `engine`, `verdict` and `cli`, 69 cases.
`tests/cli-rules.test.ts` covers `--validate` through the built CLI, including
the shipped packs.
The two that matter most run the real Opengrep: one pack that must pass, and the
same pack with the weakness moved into its safe twin, which must fail.
`tests/packaging/completion.test.ts` covers the command's completion entry.

## Owner

Department 1 — Scanners and adapters

## Never

- Never report a rule as passing because the engine could not run.
- Never derive a fixture directory by guessing between naming modes; the pack
  declares `# fixture-name:` or the run names what it could not find.
- Never edit a pack's bytes to make this command recognise it without also
  regenerating the benchmark provenance digest that covers those bytes.
