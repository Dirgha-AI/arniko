# `src/monitors/` — runtime governance and trace assessments

## Purpose

Runtime and agent behaviour monitoring:

- `runtimeGovernance.ts` — fail-closed `node:sqlite` per-task behavioural
  baselines with Ed25519 signed bundle export/import and bounded rolling-window
  loop detection (WP-B1).
- `traceBridge.ts` — converts Dirgha tool-audit JSONL traces into structured
  `AgentTrace` + `ToolCall` inputs, runs `AgenticSecurityScanner` alongside
  `RuntimeGovernanceMonitor` (`learningMode: false`), and emits Ed25519-signed
  `TraceAssessment` JSON for Lokahi policy consumption, wired via
  `arniko trace-scan` (WP-B2).
- `ebpf/` — eBPF analyzer and loader scaffolding. **Still unwired.** No shipped
  command attaches eBPF probes; keep it unadvertised until wired and tested.

## Invariants

- **Arniko recommends and proves; Lokahi decides and logs.** `traceBridge.ts`
  emits signed `TraceAssessment` evidence (`allow`, `warn`, or `pause`). It
  never autonomously terminates a live agent loop; Lokahi enforces pauses only
  under operator-configured signed manifest policy.
- **No single lexical heuristic can recommend pause.** A lone goal-divergence
  heuristic (`AGENTIC-A1-001` or `AGENTIC-A1-002`) yields `warn`. Recommending
  `pause` requires at least `minSignalsForPause` (default 2) actionable signals
  including at least one non-lexical behavioural signal.
- **Fail closed on storage, parsing, and signatures.** `BaselineStore` refuses
  `:memory:` without `testOnlyMemory: true` and throws `BaselineStoreError` on
  unwritable paths. Malformed JSONL lines throw `TraceParseError`. Unsigned or
  tampered baseline bundles and assessments are rejected.
- **eBPF loading requires privileges the product does not assume.** A loader
  that cannot attach must report why, never silently do nothing.

## Tests

Zero-mock real SQLite, Ed25519, and built-CLI subprocess tests live in
`tests/monitors/runtimeGovernance.test.ts` and
`tests/monitors/traceBridge.test.ts`. Both are guarded by WP-00
`scripts/check-no-mocks.sh`.

## Owner

Department 8 — Enterprise readiness.

## Never

- Never mock SQLite, Ed25519 signing, or subprocesses in `tests/monitors/`.
- Never allow a single lexical heuristic to emit `suggested_action: "pause"`.
- Never claim eBPF monitoring is active while `src/monitors/ebpf/` has no
  caller.
