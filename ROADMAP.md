# Roadmap

Scope: this repository, the source of Dirgha Scan (Arniko). The current release
line is `@dirgha/arniko` 0.4.1, Preview.

## Today

- `arniko scan` runs the registered scanner adapters, records every requested
  scanner with its status and reason, and emits one `arniko.findings/2` document.
  The CLI table, JSON, SARIF and MCP views project from that document.
- Reachability is a deterministic code graph over the languages in
  `src/graph/languages.ts`. A finding carries one of six states and the evidence
  that state requires. A scan where no scanner completed exits non-zero with a
  named reason.
- The default install ships first-party SCA, secrets, IaC checks and rule packs.
  It runs offline, with no model in the deterministic path.

## Next

- Close the 1.0.0 release bar, B1–B10, one small pull request at a time.

  | Item | Scope |
  |---|---|
  | B1 | Stable CLI, API and configuration surface |
  | B2 | Findings-schema stability |
  | B3 | Honest, supported scanner coverage |
  | B4 | Per-family detection quality |
  | B5 | Optional triage cascade |
  | B6 | Independent evidence |
  | B7 | Engineering and security defects |
  | B8 | Packaging, provenance and licences |
  | B9 | Performance and operations |
  | B10 | Documentation and support |
- Each change lands from `main` with a test that fails before the fix, an
  independent review at the exact head, and a green fast gate.
- Keep `docs/defects.md` current. Every open defect is fixed, wired, deleted or
  recorded as an accepted risk.

## Target

- A 1.0.0 release only when every B1–B10 gate is met on one frozen release
  candidate. The version and any publication remain the maintainer's decision.

## Out of scope

- Publishing or creating releases without the maintainer's explicit approval.
- Robotics, teleoperation, model serving, tunnels and managed operator services.
- Work outside this repository.
