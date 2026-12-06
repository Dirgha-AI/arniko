# `src/mcp-scan/` — first-party MCP and SKILL.md scanner

## Purpose

Scan MCP configurations (`.mcp.json` / `mcp.json`), `SKILL.md` files and saved
`tools/list` JSON snapshots for supply-chain attacks on agents, without ever
contacting a server. The egress a hosted equivalent requires is the liability
this scanner exists to avoid.

Rules: `E001` prompt injection in a tool description, server instructions or
skill body; `E002` tool shadowing across servers; `W021` hidden Unicode
(UTS #39), with tag and variation-selector runs decoded as evidence; `W003`
snapshot pin drift against an approved SHA-256 baseline (`--pin` writes the
baseline a later scan compares against) — the rug-pull signal.

## Invariants

- **Static only.** This module never connects to a server, never executes a
  `command` taken from a config, and never reaches the network.
- **A text hit is `present`, never `exploitable`.** Nothing was executed, so
  no hit may claim execution.
- **Failures are named, not swallowed.** A file that could not be read or
  parsed is recorded in `warnings`; a target with no scanned files is
  reported through `scannedFiles: []`, never as an empty clean result.
- **Findings join the canonical projection.** Claims carry stable ids (rule,
  location, evidence digest) and merge through `toCanonicalFindings`.
- **Pins are over content, not names.** A pin covers each tool's
  name+description+schema (and each SKILL.md); any mismatch, addition or
  removal against the baseline is drift and is reported.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/mcp-scan/scan.test.ts
```

`scan.test.ts` covers the four rules against fixtures, the pin
write/compare round trip and drift, unreadable files landing in `warnings`,
and the table/JSON/SARIF renderers.

## Owner

Department 1 — Scanners and adapters, which owns the first-party scanners.
The MCP server surface itself (`src/mcp/`) belongs to department 5.

## Never

- Never connect to, or execute anything declared by, a scanned config.
- Never report a static hit as `exploitable` or proof of execution.
- Never treat an unreadable or unscanned target as a clean result.
- Never weaken a pin comparison to make drift pass unreported.
