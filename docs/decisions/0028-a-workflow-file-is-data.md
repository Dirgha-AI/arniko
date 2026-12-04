# 0028. A workflow file is data, and the runner accepts only registered operations

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/workflows/`, `docs/workflows.md`
- **Decision owner:** Department 1 - Scanners and adapters

## Context

The parity programme names a workflow runner as its second slice: a declarative
file that chains focused scan and verify steps. The brief points at
`docs/parity/open-kritt.md` for the feature target, but that page is not on this
branch; the format below is therefore derived from the brief and from the
operations this product already implements. The programme's covering constraint
is that any parity work is a clean-room reimplementation of public behaviour,
because the reference implementation is AGPL-3.0 and Arniko is Apache-2.0 OR
MPL-2.0. No source from it was read into this repository.

The file this runner reads may come from a repository under review. That makes
it attacker-controlled input, on the same footing as a Terraform file a scanner
parses. Two designs were possible. The first executes a command string per step,
which is what a general-purpose CI file does. The second refuses the concept of
a command and maps each step to an operation the product already implements.
The first is a remote code execution surface shipped in a security product. It
loses.

The repository already has the parts the runner needs. `src/safety/input-limits.ts`
bounds a YAML or JSON read for hostile input, `yaml` is the parser the rule packs
and IaC scanners already use, and `zod` validates the detector rules file. A new
parser, a new schema library or a new expression language would be a second
implementation of a solved commodity.

## Decision

A workflow is a YAML or JSON document with `version`, `id`, optional
`description`, optional `maxSteps` and a list of `steps`. A step has a unique
`id`, one `needs` list and a `with` mapping. `type` must be one of the closed
allowlist: `scan` or `verify`. There is no command field, no shell, no script and
no interpolation; those names are refused explicitly and unknown fields are
refused at every level. Argument paths must be relative, POSIX and confined to
the run's root.

The document is read through `src/safety/input-limits.ts` and validated with
`zod` before it is planned. The plan is a topological order with declaration
order as the only tie-break, and a cycle is refused before a step runs. A dry
run returns that plan and reports `executed: 0`; it calls no handler. A real run
calls the handler the caller registered for each step type. A missing handler, an
unmet dependency, a throw and a malformed answer are each a named failure or
skip, never a completed step.

## Consequences

- A workflow cannot execute an arbitrary binary, and cannot widen that boundary
  without a code change, a new argument schema and a new decision record.
- A step type outside the allowlist is refused at validation, before a handler
  is looked up. A step whose dependency did not complete is skipped with the
  dependency named, so a proof never runs against a missing scan.
- The runner owns no scanner list and no verification logic. It passes typed
  arguments to handlers, and the scan and verify modules keep their own refusals.
- A caller must register handlers to get a run. The module ships no default
  executor, so the command binding is the next slice rather than a hidden
  process launch here.
- The format cannot express a conditional, a loop or a matrix. A workflow that
  needs one is two workflows or a change to this record.
- The cost is a narrower format than a general CI file. Department 1 pays it in
  the refusal tests that keep the allowlist closed.

## What would reverse this

A second consumer that needs a branch or a loop inside one file, or a hosted
runner that executes untrusted workflows on behalf of a customer, would force a
new decision about an expression language and a stronger isolation boundary.
Neither exists in this slice.
