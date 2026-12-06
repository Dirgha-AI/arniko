# 0028. An agent adapter runs one allowlisted binary, and its output is not a finding

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/adapters/`, `tests/adapters/`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

The parity backlog asks for external agent adapters behind one interface
(`docs/parity/open-kritt.md`, `parity-2`). The candidates are coding-agent CLIs
the operator installs: Codex, Claude Code and Grok Build. They are not libraries
we can import, and their flags change between releases.

The dangerous shape is a workflow or a request that names a command. A file that
can choose a binary or an argument is a file that can start any process, and the
agent CLIs themselves can run shell commands. The repository already refuses
that shape for workflows (ADR-0028 on the M6 branch, `src/workflows/`).

The second hazard is the product claim. An agent writes prose. A finding needs a
rule id, a location and evidence. Treating a sentence as a finding, or a zero
exit as a completed check, is the false-clean defect this repository exists to
prevent (ADR-0002).

## Decision

`src/adapters/` exposes one port. A request carries an agent id, a workspace, a
prompt, a timeout and a dry-run flag; no other field is accepted. A closed
registry owns the executable, the version probe, the fixed argv and the output
reader for each adapter.

The prompt goes to the child's stdin, the process runs without a shell, and its
working directory must resolve inside the run root. A dry run derives the plan
and starts nothing. A run is `ran` only when the adapter's own terminal event
arrived. A missing binary, a refused probe, a timeout, a non-zero exit, an
unreadable stream or an agent-reported failed turn is `skipped` or `failed`.

Output goes to a per-run scratch directory, and no adapter produces a finding.

Only Codex is a reference adapter, because its non-interactive mode documents a
JSON Lines machine stream. Claude Code and Grok Build are listed as planned and
are skipped until their argv and reader are verified against their own docs. A
guessed flag is not an adapter.

## Consequences

- A workflow file can ask for an agent by id and cannot choose what runs.
- A caller can show the plan before a run, and the plan contains no prompt text.
- A completed run has a transcript and a record, not a verdict.
- The cost is one adapter at a time. A new agent means a verified invocation, a
  reader for its own output, a fake binary and a test that fails when either
  changes.
- The scratch directories are evidence and are not deleted by this module. The
  caller pays for retention.

## What would reverse this

An agent CLI that publishes a stable structured-findings interface could move
the output reader closer to a parser. That would need a separate decision, and
it would still not make an agent's message evidence without a rule and a
location. An operator need for arbitrary adapters would require a signed
registry rather than an open request field.
