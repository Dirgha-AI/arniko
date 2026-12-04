# 0030. A post-script is data, and its verdict is not the finding's state

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/exporters/`, `src/verify/`, `docs/formats.md`, `docs/parity/open-kritt.md`
- **Decision owner:** Department 4 — Contract and reporting (Department 3 consulted: `src/verify/` owns `exploitable`)

## Context

An export carries findings, claims and coverage. A reviewer also needs the notes
and PoC material that explain what was checked after the scan.

A runner design would read a file and execute a step. That needs a shell, a
package manager or an agent runtime. Each one turns a customer file into code we
run.

It also creates a second road to `exploitable`, beside `src/verify/state.ts`
and ADR-0003.

## Decision

A post-script is a declarative record. It is validated by
`src/exporters/postScripts.ts` with the pinned `zod`. The step kinds are `mark`,
`report` and `poc`. The schema is strict. It refuses `shell`, `command`,
`install`, `run`, `script`, a path or any other field.

A `mark` step carries `verified`, `refuted` or `inconclusive`, plus evidence. The
verdict is recorded in `postscripts.json` with `basis: declared-in-post-script`.
It never changes `finding.state` and cannot produce `exploitable`.

Report and PoC text is inert UTF-8 under `reports/` and `pocs/`. A header and a
manifest label call it `attacker-influenced`. The export hashes the bytes and
never runs them.

A step targets an existing canonical finding. An absent id fails the step. A
failed step makes the bundle partial, and the command exits 1.

## Consequences

- **Allowed:** a reviewer can attach notes and PoC text without an execution surface.
- **Forbidden:** a post-script that runs code, installs a package, creates a finding, writes `state`, or yields `exploitable`.
- **Cost:** a post-script can only annotate findings the scan produced. A proof that must run goes through `src/verify` and a new record.

## What would reverse this

A measured need to run a proof at export time would justify an execution step. It
would need a sandbox under ADR-0025. It would be a new record, not an edit to
this one.
