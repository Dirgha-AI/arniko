# `src/mcp/` — the Model Context Protocol server

## Purpose

Expose Arniko to an agent harness over stdio: `arniko_scan_path`,
`arniko_get_scan`, `arniko_scan_findings`, `arniko_shield_check`. A harness calls
Arniko as a tool instead of parsing terminal output. `engageTools.ts` defines the
engagement tools (`arniko_engage_demo`, `arniko_plan_preview`,
`arniko_suite_doctor`) with injected dependencies; they are not registered in
`TOOLS` yet, so a harness cannot call them until they are.

## Invariants

- **Every tool reads.** There is no tool that edits, deletes or patches code, and
  `arniko_scan_path` writes nothing into the directory it scans: the graph index
  goes to the user's cache (`src/graph/scan.ts`).
- **stdout carries protocol messages and nothing else.** The CLI points
  `process.stdout.write` at stderr before loading this module, so a scanner
  adapter's stray print cannot corrupt the JSON-RPC stream.
- **A scan that could not be trusted is a tool error with the reason**, never an
  empty finding list: an empty list reads as "clean" to the agent that asked.
- **A bad engagement-tool call is an error with a named reason**
  (`invalid_args`, `invalid_mandate`, `unknown_tool`, `tool_failed`), never a
  plausible-looking empty result.
- **A stopped or failed scan is reported as failed**, including the cause from
  the contract's failure vocabulary.
- **The protocol version is negotiated** from `SUPPORTED_PROTOCOL_VERSIONS`,
  newest first, and the client's version is echoed when supported.
- **`codeql` is not offered** because it writes into the working directory.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/mcp
```

`server.test.ts` (handshake, unknown method, malformed line), `session.test.ts`
(the stdio loop and shutdown), `findings.test.ts` (the projection and its alias
fields), `engageTools.test.ts` (the engagement tool definitions and their
refusals), plus `tests/e2e/mcp.test.ts` for a real spawn.

## Owner

Department 5 — Platform and API.

## Never

- Never write a log, banner or progress line to stdout.
- Never return `[]` for a scan that did not run.
- Never advertise a tool that mutates the scanned tree.
- Never index into the target from here; the cache location is what makes the
  read-only claim true.
