# Target selection: which files a scan reads

`arniko scan` selects the files a local path target reads before any scanner starts. `src/cli/targets.ts` applies the rules once. The selection is authoritative for `arniko-secrets` and `arniko-iac`.

Every skipped path is recorded with a kind and a reason. The run prints `Targets: N files selected, M skipped (...)` when anything was skipped. A run that selects nothing prints the reason and exits 2 before a scanner starts.

## Ignore files

- The project root's `.semgrepignore` replaces the default template. The project root is the nearest Git root above the target, or the target directory itself when there is none.
- `--project-root <dir>` sets the project root explicitly. It must be an ancestor of the target. No VCS files apply when it is given.
- Only the project-root `.semgrepignore` is read. A `.semgrepignore` in a subdirectory is not consulted unless the root file includes it with `:include`.
- `:include <file>` reads another ignore file in order. The path resolves relative to the including file. A path that resolves outside the project root is refused, including through a symlink. `:include` nests at most ten files deep. Any other colon directive is refused.
- Patterns follow gitignore syntax: comments, blank lines, `!` negation, trailing `/` for directories, a leading `/` or an inner `/` to anchor, `*`, `**`, `?` and character classes. The last matching rule wins.
- A pattern that does not compile is a usage error. The message names the file and line, or the flag, and the pattern. This covers `.semgrepignore`, an included file, a `.gitignore` file, `--exclude` and `--include`. The run exits 3 and starts no scanner.
- An ignore file that cannot be read is a usage error naming the file.

## Git ignore files

- `.gitignore` files from the project root down to the target apply unless `--no-git-ignore` is given. A nested `.gitignore` below the target is read during the walk.
- A file tracked by Git, and its parent directories, are exempt from `.gitignore` matching.
- `.git` is always excluded. That holds when a project `.semgrepignore` replaces the default template and when `--no-git-ignore` is given.

## Default exclusions

When no project `.semgrepignore` exists, the default template excludes:

`.git`, `.svn`, `.hg`, `_darcs`, `CVS`, `build/`, `vendor/`, `dist/`, `*.min.js`, `.env/`, `.tox/`, `node_modules/`, `.npm/`, `.yarn/`, `.venv/`, `_opam/`, `_build/`, `_cargo/`, `test/`, `tests/`, `testsuite/` and `*_test.go`.

- A directory pattern excludes that directory name at any depth. It does not spill into a sibling name: `tests/` excludes `tests/` and leaves `tests2/` selected.
- A file pattern excludes matching files anywhere: `*.min.js` excludes `src/app.min.js` and leaves `src/app.js`.
- A project `.semgrepignore` replaces the default template completely. List in that file any default you still want.

## Overrides

| Control | Effect |
|---|---|
| `.semgrepignore` | Replaces the default template for the project. |
| `:include <file>` | Adds patterns from another file inside the project root. |
| `--exclude <glob>` | Adds an exclusion. It overrides a `.semgrepignore` negation. |
| `--include <glob>` | Narrows the selected set last. It never re-includes an excluded file. |
| `--no-git-ignore` | Turns off `.gitignore` matching. `.semgrepignore`, `.git`, `--exclude` and `--include` still apply. |
| `--project-root <dir>` | Sets the ignore-file root. The target is matched on its resolved path. |
| `--max-target-bytes <n>` | Skips files larger than the cap. Default 1,000,000 bytes; zero or negative disables. |
| `--scan-unknown-extensions` | Selects an explicitly named file whose extension is unknown. Directory walks are not filtered by extension. |
| `--skip-unknown-extensions` | Negates `--scan-unknown-extensions`; the default. |
| `--lang <language>`, `-l` | Names the language of an explicit file with an unknown extension. |

- An explicitly named file is scanned even when its parent directory matches a pattern. A file-level pattern still skips it. Under the default template, `arniko scan --target src/app.min.js` skips the file.
- Symlinks are not followed. Each symlink is recorded as a `symlink` skip.
- An excluded file is not counted as an unanalysed source. A selected file that the graph walker later skips is reported as `excluded` in the coverage census.

## Scope

- A hosted project ignore setting is a separate configuration surface. It is not implemented here.
- Exclusion is not finding triage. `arniko.ignore/1` (`src/policy/ignore.ts`) excludes findings with a reason and an expiry. Target selection decides which files a scan reads.
- Scanners that walk the target themselves (`dependencies`, external binaries) and `arniko ci`/MCP do not use this selection yet.
