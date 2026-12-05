# `src/ci/` — CI configuration generator

## Purpose

`github-action.ts` renders a workflow YAML for a customer's repository: checkout,
install Arniko, run `scan` with the chosen types, upload SARIF.

**The generator is exercised by a test, not by a command.** No command imports
it. `tests/ci/github-action.test.ts` renders both templates, lifts the `arniko
ci` command line each one produces, and runs the shipped binary with that argv
against a real repository. The YAML itself is not executed by CI here.

## The comparison

`tree.ts` indexes a side (a commit or a directory) by the git blob id of every
file it holds. `diff.ts` decides what changed and what can be said about it.
`run.ts` wires the two sides, the census of each, and the lists of what was not
compared.

## Invariants

- **An appearance is introduced only on evidence.** The base tree does not hold
  the file, or the scanner that reports the finding completed against the base and
  was wired to read it. There is no third answer that counts as introduced.
  `tests/ci/diff.test.ts` removes one leg of that evidence at a time.
- **A directory side and a commit side are the same kind of index.** A blob id
  computed from a file equals the id git computed for it, or every file in a
  directory would look changed. `tests/ci/tree.test.ts` holds them equal.
- **The comment names what was not compared.** A list, or one sentence saying
  there is nothing to name. Never a silence.
- **A report mode narrows the view and nothing else.** The summary, the SARIF
  projection and the gate keep every finding.

- **Generated YAML is a deliverable, so it must be exercised.**
  `tests/ci/github-action.test.ts` renders the workflow and asserts the pieces
  that matter: pinned action versions, `permissions: contents: read`, and the
  `fail-on` value the caller asked for.
- **The install step names a version**, not a moving `install | sh`. The
  version is `package.json`'s through `releaseVersion()`, so the template cannot
  name a release the tree stopped building; `action.yml`'s static default is
  held to the same value by `tests/packaging/artifacts.test.ts`.
- **A hash inside the template is provisional.** `RELEASE_SHA256` is not the
  tree's tarball hash, because the template ships inside that tarball. The
  release commit regenerates it from the built asset, and a stale pair fails the
  install check loudly rather than running without evidence.
- **`if: always()` belongs on the SARIF upload**, so a failing scan still
  publishes its findings.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

`tests/ci/github-action.test.ts` imports `github-action.ts` and `gate.ts`, and
runs the command line each generated template produces.

## Owner

Department 7 — Release and distribution.

## Never

- Never ship a generated workflow that runs an unpinned installer in a customer's
  repository.
- Never claim the generated configuration is tested while nothing runs it.
- Never wire it to a route without a test that renders and parses the YAML.
