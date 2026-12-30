# Releases and tags

**Status: Preview.** The source is available today. `@dirgha/arniko` 0.4.0 is
published on npm and tagged `v0.4.0`; 0.4.1 is prepared for the next patch
release.

A release tag names the version in `package.json` at the commit it points at.
`v0.4.0` is the current release line, published on npm on 2026-12-30. Pushing a
`v*` tag runs `.github/workflows/publish.yml`: it checks the tag against
`package.json`, runs the gate, builds the tarball and publishes with npm
provenance.

## Tag history

| Tag | Commit | package.json | State |
| --- | --- | --- | --- |
| `v0.2.0` | `b6c0e35b` | 0.2.0 | GitHub release, 2026-11-09 |
| `v0.2.1` | `7ee10d44` | 0.2.1 | tag only, 2026-11-28 |
| `v0.2.2` | `d69f6c0d` | 0.2.2 | GitHub release published 2026-12-27 from the 2026-12-04 release branch |
| `v0.2.3` | `35b53377` | 0.2.3 | removed 2026-12-27; never merged to main or released |
| `v0.3.0` | `5b33884b` | 0.3.0 | GitHub release and npm publish, 2026-12-28 |
| `v0.3.1` | `fb368b1f` | 0.3.1 | GitHub release and npm publish, 2026-12-28 |
| `v0.4.0` | `ef029cf3` | 0.4.0 | GitHub release and npm publish, 2026-12-30 |
| `v0.4.1` | — | 0.4.1 | prepared; tag not created yet |

The `v0.2.2` and `v0.2.3` tags were cut from the `release/2026-12-04/arniko`
branch, not from `main`. The `v0.2.3` tag named a version newer than the 0.2.2
release line and was removed on 27 December 2026. Its tag object was
`c6cebb0fe9fd5dd820fbf0ad3e3a9e3769bebcc7`, recorded here so the history stays
readable.

## The tag check

`pnpm supplychain:check` runs `tags` beside `pins` and `drift`. It reads every
tag in the clone and compares the tag name with the `package.json` version at
that commit. A tag that names a different version, or a version newer than
`package.json`, fails the check. A tag whose commit is not an ancestor of the
checked branch is a warning.
