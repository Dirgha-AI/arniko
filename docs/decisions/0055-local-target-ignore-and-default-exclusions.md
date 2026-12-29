# 0055. Local target ignore files and default exclusions are one declared contract

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/cli/targets.ts`, `src/cli/AGENTS.md`, `tests/cli-targets.test.ts`, `tests/cli-target-ignore-contract.test.ts`, `docs/target-selection.md`
- **Decision owner:** Department 7 — Release and distribution

## Context

ADR 0044 established target selection before any scanner reads a file. It left three questions open. What happens to a malformed ignore rule? How far can `:include` reach? Which ignore files and default exclusions apply at which root?

A malformed rule escaped as a raw regular-expression error and exited 1. A `:include` path could resolve outside the project root. The default template and the project-root-only `.semgrepignore` were tested in part but not stated as one contract.

## Decision

The local target ignore contract is:

- The project root's `.semgrepignore` replaces the default template. Only that file is read unless `:include` names another file inside the project root.
- A `:include` path that resolves outside the project root is a usage error. That includes a path through a symlink. `:include` nests at most ten files deep.
- A pattern that does not compile is a usage error naming the source (file and line, or flag) and the pattern. This covers `.semgrepignore`, included files, `.gitignore` files, `--exclude` and `--include`. The run exits 3 and starts no scanner.
- An unreadable ignore file is a usage error naming the file.
- The default exclusions apply only when no project `.semgrepignore` exists. `.git` is always excluded.
- A nested `.semgrepignore` is not consulted. The root file and its `:include` chain are the declared ancestry.
- An explicitly named file is scanned when its parent directory matches a pattern. A file-level pattern still skips it.

## Consequences

- An operator sees which file, line or flag carries a broken pattern. The run exits 3 instead of 1.
- A project cannot pull ignore rules from outside its root.
- The default exclusion list and its override paths are documented in `docs/target-selection.md` and pinned by `tests/cli-target-ignore-contract.test.ts`.
- Hosted project ignore settings remain out of scope and are not claimed.
- Finding triage stays separate: `arniko.ignore/1` excludes findings, not files.

## What would reverse this

A declared need for nested `.semgrepignore` discovery or for a shared ignore file outside the project root.
