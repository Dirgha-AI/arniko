# Install module contract

## Purpose

Install Arniko skills, rules, permissions, MCP entries, and opt-in review hooks into supported agent hosts without overwriting user work. Config and custom-scanner trust are explicit, versioned documents.

## Invariants

- Installation is planned before writes and backs up changed files.
- A second run is idempotent.
- Arniko removes only leaves and files its lock proves it owns.
- Edited user files are retained and reported as conflicts.
- Hooks are opt-in and fail closed on the configured verdict set.
- Human override is explicit and recorded.
- Custom scanners require digest-based approval before execution.

## Tests

- `tests/install/config.test.ts`
- `tests/install/plan.test.ts`
- `tests/install/hooks.test.ts`
- `tests/install/cli.test.ts`

## Owner

Department 7 — Release and distribution.

## Never

- Never overwrite an unowned file without `--force`.
- Never execute a custom scanner merely because it appears in config.
- Never install hooks without explicit opt-in.
- Never delete a user-edited file during uninstall.
