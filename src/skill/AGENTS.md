# Skill module contract

## Purpose

`arniko skill scan <path>` scans one skill directory (a root `SKILL.md` plus
bundled scripts) and prints a machine-readable verdict. File enumeration is
the credential scanner's own `walkTextFiles`; detection is `SecretsScanner`
run per selected file. No parallel scanner lives here.

## Invariants

- Symbolic links inside the tree are never followed out of it.
- The scan writes nothing: no report lands in the target or beside it.
- stdout carries one document; `--json` carries exactly one JSON object.
- Exit codes: 0 clean, 1 findings at any severity, 2 usage/target error or
  an incomplete scan (verdict `error`).

## Tests

- `tests/skill/cli.test.ts`

## Never

- Never follow a symlink to satisfy the SKILL.md or script selection.
- Never widen the selection beyond `SKILL.md` and script/extensionless text
  files without saying so in `--help`.
- Never report a file the scanner could not read as clean.
