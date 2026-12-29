# 0041. Target selection is one native contract before any scanner reads a file

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/cli/targets.ts`, `src/cli.ts`, `src/secrets/detect.ts`, `src/iac/scan.ts`, `src/scanners/opengrep.ts`, `tests/cli-targets.test.ts`
- **Decision owner:** Department 7 — Release and distribution

## Context

Each scanner walked the target itself: `arniko-secrets` skipped its own
directories, `arniko-iac` another set, and the opengrep adapter passed
`--no-git-ignore` with no exclude list. There was no CLI way to include or
exclude a path, no `.semgrepignore`, and no project-root control, so a scan
could read a file the operator meant to leave out and could not say which.

## Decision

`src/cli/targets.ts` selects the files a local path scan reads, once, before any
scanner starts. It applies the default `.semgrepignore` template (or the
project's own file, including `:include`), `.gitignore` unless `--no-git-ignore`
(tracked files are exempt), repeatable `--exclude` and `--include` patterns, and
`--project-root` (which assumes no VCS). `.git` is always excluded. `--exclude`
overrides `.semgrepignore`; `--include` narrows after every other filter and
never re-includes an excluded file. The selected paths reach `arniko-secrets`
and `arniko-iac` as a `files` list, the equivalent flags reach the opengrep
adapter, and the coverage census counts only selected files. A run that selects
nothing prints the reason and exits 2 without starting a scanner.

## Consequences

- Every scanner reads the same set, and the run prints `Targets: N selected, M
  skipped (...)` when anything was skipped.
- A file the operator excluded is not counted as an unanalysed source.
- `arniko scan` respects `.gitignore` by default; `--no-git-ignore` restores
  scanning gitignored files, and the default template skips `tests/`, `build/`,
  `vendor/`, `dist/` and dependency directories.

## What would reverse this

A scanner that cannot accept a file list, or a target mode (remote, image) that
needs its own selection contract, would justify a new record.
