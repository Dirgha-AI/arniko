# `src/ci/` — CI configuration generator

## Purpose

`github-action.ts` renders the GitHub Actions and GitLab CI workflow templates.
`templates/index.ts` is the registry behind `arniko ci --template <name>`: one
public CI job definition per provider or adapter, each with a pinned install,
the `arniko ci` gate and a header comment naming its boundary.

`tests/ci/github-action.test.ts` renders both templates, lifts the `arniko ci`
command line each one produces, and runs the shipped binary with that argv
against a real repository. `tests/ci/templates.test.ts` runs the command and
checks the names, the policy and the refusals. The YAML itself is not executed
by CI here.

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

- **Execution errors are distinct from findings and target coverage.**
  `CiResult.execution.errors` preserves native source errors and failed/cancelled
  runs. `--suppress-errors` changes the process exit only: it never erases the
  error, turns execution into a pass, or suppresses a separately applicable
  policy block. `--fail-on none` stays report-only with its existing process exit.
  `tests/cli-targets.test.ts` covers local target selection, including cancellation
  and timeouts. `tests/ci/execution-outcome.test.ts` covers CI's retained native
  diagnostics and gate policy. See ADR 0063.
- **Generated YAML is a deliverable, so it must be exercised.**
  `tests/ci/github-action.test.ts` renders the workflow and asserts the pieces
  that matter: pinned action versions, `permissions: contents: read`, and the
  `fail-on` value the caller asked for.
- **The install step names a version**, not a moving `install | sh`.
- **`if: always()` belongs on the SARIF upload**, so a failing scan still
  publishes its findings.
- **A template names a command and a policy that exist.** `renderTemplate`
  validates `--fail-on` through `parseFailOn` and `--schedule` through the
  operator's UTC five-field parser before it prints. A template that embeds a
  policy the scanner refuses is a pipeline that fails a day later.
- **A template name is matched exactly.** `github-actions` and `GitHub` are
  refused with the list of names; no prefix, case or substring match.
- **A template creates no credentials and claims no hosted app.** The header
  comment names the boundary; the provider's runner executes the file.

A CI baseline Git ref is not the accepted-findings document. Its explicit commit,
source ref, resolved base tip, head and verified merge base are separate identities.
`--baseline-ref <ref>` and `ARNIKO_BASELINE_REF` select the pull-request fork point;
`--baseline-commit <ref>` and `ARNIKO_BASELINE_COMMIT` select an exact commit.
Command-line values precede environment values; a configured PR event supplies the
automatic base default. Missing history fails inconclusively, never substitutes a
base tip or turns an unread comparison into "no findings". The existing suppression
switch is one opt-in to head-only fallback; explicit `--no-baseline-commit` is
the other. Missing baseline selection remains a usage error either way. Native `--base`/`--head` remains an
explicit full-tree comparison with unchanged scope/rule behavior. No baseline
trigger outside relevant PR Git state is a head-only discovery report, not a
new-code coverage or introduction claim (`ciBaseline.ts`, ADR-0057).
Contradictory selection flags are usage errors. Suppression covers only Git
revision, history and resolution failures; an unreadable remote ref never
falls back to a local branch with the same name.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

`tests/ci/github-action.test.ts` imports `github-action.ts` and `gate.ts`, and
runs the command line each generated template produces.
`tests/ci/templates.test.ts` runs `arniko ci --template` through the built CLI.

`tests/ci/baseline.test.ts`, `tests/cli/ci-baseline.test.ts` and
`tests/ci/nativeBaselineCli.test.ts` cover selection, failure policy and native
CLI routing. `tests/ci/run.test.ts` covers the explicit input paths.

## Owner

Department 7 — Release and distribution.

## Never

- Never ship a generated workflow that runs an unpinned installer in a customer's
  repository.
- Never claim the generated configuration is tested while nothing runs it.
- Never wire it to a route without a test that renders and parses the YAML.
- Never render a template for a name the registry does not list, or by prefix
  or case match.
- Never embed a policy or cron the scanner would refuse.
