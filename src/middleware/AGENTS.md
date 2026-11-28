# `src/middleware/` — the prompt shield

## Purpose

`SecurityShield` and `arnikoMiddleware`: a self-contained prompt-injection and
secret/exfiltration check for LLM traffic, optionally accelerated by
`wasm/lokahi_gate.wasm` through a C ABI. It replaces the broken external
`@dirgha/security-shield` dependency and is used by the MCP `arniko_shield_check`
tool and exported from `src/index.ts`.

## Invariants

- **The WASM gate is an accelerator, not a requirement.** When the binary is
  absent the JavaScript implementation runs; behaviour must not change with the
  binary present or absent, only speed.
- **The gate is loaded from two sources and nothing else**: an explicit
  `wasmPath`, which is authoritative — a missing file there is a misconfiguration
  and must not be papered over by loading something else — or the copy that ships
  with the package. A module that does not export `lokahi_alloc`,
  `lokahi_free`, `lokahi_c_abi_evaluate_utf8` and `memory` is rejected, because
  the absence of an allocator means the binary is not what `scripts/build-wasm.sh`
  produces.
- **The shipped artifact is pinned by a test, not by the loader.**
  `wasm/lokahi_gate.wasm.sha256` is checked in
  `tests/security/lokahi-gate.test.ts`, which hashes the file in the tree. The
  runtime does not hash the binary on every start, so the record of what shipped
  is the test.
- **A missing gate is reported, not hidden**: the shield returns a finding naming
  `lokahi_gate.wasm could not be loaded` and falls back to the JavaScript
  patterns.
- **A finding from the shield is a finding, not a block decision made silently.**
  The result records which pattern matched and what it matched.
- **The shield never rewrites or forwards the payload it inspects.**

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/security/lokahi-gate.test.ts tests/security/sif.test.ts
```

`lokahi-gate.test.ts` covers the gate with and without the WASM module and the
checksum path.

## Owner

Department 8 — Enterprise readiness (hardening).

## Never

- Never load a WASM binary from a path other than the explicit `wasmPath` or the bundled artifact.
- Never let the presence of the accelerator change a verdict.
- Never add a detector without a test that it fires on a positive and stays quiet
  on a negative; a detector that always fires is noise and one that never fires
  is theatre.
- Never expose the raw payload in the result or in a log.
