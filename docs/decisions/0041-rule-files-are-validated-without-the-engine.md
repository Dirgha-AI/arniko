# 0041. Rule files are validated without the engine

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/rules/`, `docs/rule-packs.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

`arniko rules test` runs every rule against its fixtures and needs the engine.
A rule file with a missing message or no pattern fails there only after the
engine starts, and a repository that wants to lint its rules in a fast job had
no command for it. The peer CLI has a `--validate` flag that checks rule files
without running them.

## Decision

`arniko rules validate [path]` checks the YAML, the pack header when one is
present, the rule ids, and the fields every rule needs: languages, a message, a
severity and at least one pattern, or both taint sources and sinks. It needs no
engine. A plain ruleset with no header is valid on its own; a directory is
searched for packs and plain rulesets. Exit 0 valid, 1 invalid, 2 nothing found.

## Consequences

- A rule file can be linted in a fast job before the engine runs.
- A missing message, language, severity or pattern is named with its rule id.
- A plain ruleset without a pack header is accepted, because the header is for
  citing a pack, not for reading a rule.
- `rules test` still checks the same fields when it runs, so the two cannot
  disagree about a rule that is broken.

## What would reverse this

A rule schema published by the engine that the command can validate against
directly, or a rule format that carries its own validator.
