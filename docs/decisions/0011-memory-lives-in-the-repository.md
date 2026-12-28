# 0011. Agent memory lives in the repository

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `AGENTS.md`, `GLOSSARY.md`, `docs/decisions/`, `docs/defects.md`, `docs/testing.md`, `docs/ownership.md`, `src/*/AGENTS.md`
- **Decision owner:** Arniko (delivery)

## Context

What the project knows was split in two. One half was a rules file and a notes
file kept outside the repository, which every agent thread inherits and no contributor
sees. The other half was the code, which everyone sees and which says nothing
about why. A decision made in a
thread reached the repository only as a diff, so the next agent re-opened it.

A defect class that shipped three times was written down once, in a notes file, and
the fourth adapter repeated it. Neither half was wrong; the split was. A rule that
lives where the code cannot read it is a rule the code drifts from.

## Decision

The durable memory is in the repository, in one copy, read by agents and people
alike. `AGENTS.md` at the root is the entry point and states the read order. The
vocabulary is `GLOSSARY.md`. Decisions with their reasons and dates are
`docs/decisions/NNNN-*.md`, indexed by module.

The defect register is `docs/defects.md`. The test policy and the module audit are `docs/testing.md`.
Ownership and the conflict protocol are `docs/ownership.md`. Each module's
contract is its own `AGENTS.md`.

The rule that keeps it true is the definition of done. Documentation, changelog
and tests ship in the same commit as the code, and
`tests/docs/agent-system.test.ts` fails when the structure drifts.

## Consequences

- A contributor with no access to the internal notes has the same rules an agent does.
- A thread's transient state — what is in flight, who is blocked — stays out of the
  repository, in internal notes. A repository document that describes the
  current week is wrong next week.
- Every change now pays a small documentation cost. That cost is the mechanism: a
  decision that is not written down is not a decision the next agent can honour.
- The internal `AGENTS.md` and `CREW.md` remain the captain-scope instructions for
  how threads behave; they point at this repository for the rules that apply to
  code.

## What would reverse this

A documentation system generated from code annotations that makes the handwritten
contract redundant. Even then there has to be one entry point that says what to
read in what order; the format would change, not the location.
