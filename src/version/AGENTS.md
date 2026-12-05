# Version module contract

## Purpose

Read package, git, documentation, and built-artifact version claims and report drift without changing any of them, and expose the one release version reader every runtime surface uses.

## Invariants

- `package.json` is the single release version source. `releaseVersion()` reads it; `arniko --version`, `/health`, the SARIF driver and the generated CI templates call that function instead of carrying a copy. A test fails if a stale `0.x.y` literal comes back.
- A value that derives from `package.json` at runtime is not a static artifact claim. The doctor does not report a `/health` payload built on `releaseVersion()` as unread; there is no independent literal to compare.
- `RELEASE_SHA256` in the CI template is not the tree's tarball hash: the template is inside the tarball that hash names, so the release commit regenerates it from the built asset.
- The doctor is read-only.
- Historical changelog entries are not current version claims.
- Missing claims are reported, never inferred.
- `--check` exits non-zero on drift.
- Git state includes commit, tag, nearest tag, and dirty tree.

## Tests

- `tests/version/doctor.test.ts`
- `tests/version/release.test.ts`

## Owner

Department 7 — Release and distribution.

## Never

- Never rewrite a version to make the report pass.
- Never treat a historical release note as the current version.
- Never hide a dirty tree or missing tag.
