# 0043. Target selection is one native contract before any scanner reads a file

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/cli/targets.ts`, `src/cli.ts`, `src/secrets/detect.ts`, `src/iac/scan.ts`, `src/graph/coverage.ts`, `src/scanners/opengrep.ts`, `tests/cli-targets.test.ts`
- **Decision owner:** Department 7 — Release and distribution

## Context

Each scanner walked the target itself. `arniko-secrets` skipped its own directories, `arniko-iac` another set, and the opengrep adapter passed `--no-git-ignore` with no exclude list. There was no CLI way to include or exclude a path. There was no `.semgrepignore` and no project-root control.

## Decision

`src/cli/targets.ts` selects the files an `arniko scan` local path target reads, once, before any scanner starts. It applies the default `.semgrepignore` template or the project's own file, including `:include`. It reads `.gitignore` from the project root down to the target unless `--no-git-ignore`; tracked files and their directories are exempt. Repeatable `--exclude` and `--include` patterns and `--project-root` (no VCS, matched on the resolved path) follow.

`.git` is always excluded. `--exclude` overrides `.semgrepignore`. `--include` narrows after every other filter and never re-includes an excluded file. The selected paths reach `arniko-secrets` and `arniko-iac` as an authoritative `files` list, and the equivalent flags reach the opengrep adapter. The coverage census counts only selected files. A run that selects nothing prints the reason and exits 2.

## Consequences

- The native file-reading scanners read the same set, and the run prints `Targets: N files selected, M skipped (...)` when anything was skipped.
- Scanners that walk the target themselves (`dependencies`, the external binaries) are not restricted yet. `arniko ci` and the MCP scan tool do not call it. That is a known limitation, not a claim.
- A file the operator excluded is not counted as an unanalysed source. A selected file under a directory the graph walker skips is reported as excluded, not indexed.
- The opengrep adapter receives the raw `--include`/`--exclude` patterns, so a pattern the engine reads differently can give it a different file set from the native selection.
- A scanner that cannot accept a file list, or a target mode (remote, image) that needs its own selection contract, would justify a new record.
