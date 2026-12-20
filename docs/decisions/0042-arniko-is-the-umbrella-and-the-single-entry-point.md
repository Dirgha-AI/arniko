# 0038. Arniko is the umbrella and the single security entry point

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/suite/`, `package.json`, `docs/umbrella.md`
- **Decision owner:** Department 4 - Contract and reporting (with 5 for the CLI surface)

## Context

Dirgha's security work now exists in five places with five front doors:

| Component | Where it lives | Its own entry point today |
|---|---|---|
| Arniko (SAST, IaC, SBOM, graph, engagement work) | `@dirgha/arniko`, TS CLI | `arniko` |
| Lokahi (policy gate, MCP proxy, approvals) | `lokahi` on PyPI + Rust `dak` | `lokahi`, `lokahi-gate`, `lokahi-gateway`, `lokahi-sign`, `lokahi-approve` |
| Hetu (offline witness verifier, Merkle epochs) | separate repo + Dirgha receipts | none installed locally as a command |
| Authority Bounds (differential/identifiability research lib) | `authority_labs` (Python) | `python -m authority_labs` |
| Dirgha Lab (simulation, campaigns, drivers) | `@dirgha/lab-*` npm packages | `dirgha-lab-sdk`, plus `dirgha lab` in the runtime |
| Dirgha Decision Model (DDM) | Python package in `arniko-ddm-training` | **declares itself `name = "arniko"`** on PyPI |

That last row is the collision this decision must stop: the Python decision model already claims the name `arniko` (with an `arniko-conformance` script), while `@dirgha/arniko` is the TypeScript scanner. Two packages, one name, two languages, one registry each - a consumer reading "arniko" cannot tell which product they installed.

A buyer also cannot tell which command to run. "Use Arniko" today means: install the npm CLI, then separately install Lokahi, then find the Hetu verifier, then maybe the lab packages.

## Decision

**Arniko is the product name and the single entry point.** It is a suite, not a single package: one CLI (`arniko`, from `@dirgha/arniko`) that exposes every security capability as a command, and one Python distribution (`arniko`, on PyPI) that carries the Python-side modules behind the same vocabulary. Every other component stays a real package with its own release cadence, and is *reached through* Arniko rather than advertised as a separate front door.

### The module map

| Command | Module | Backing package | Where it runs |
|---|---|---|---|
| `arniko scan`, `iac`, `sbom`, `ci`, `graph`, `rules`, `benchmark`, `review` | Scanning | `@dirgha/arniko` | in-process (TS) |
| `arniko engage`, `attack`, `target` | Dynamic engagement | `@dirgha/arniko` | in-process (TS) |
| `arniko verify`, `witness` | Evidence verification | `@dirgha/arniko` + Hetu verifier | in-process; Hetu as a binary when present |
| `arniko gate`, `approve` | Policy decision | `lokahi` | a child process (`lokahi`), fail-closed when absent |
| `arniko decide` | Decision model | `arniko-ddm` (renamed from `arniko`) | a child process, CPU only |
| `arniko bounds` | Authority Bounds | `authority-bounds` | a child process |
| `arniko lab` | Simulation and campaigns | `@dirgha/lab-*` / `dirgha lab` | a child process |
| `arniko suite` | **This registry**: what is installed, what is not, and why | `@dirgha/arniko` | in-process |

### Packaging

- **npm:** `@dirgha/arniko` is the umbrella CLI. `@dirgha/lab-*` stay separate packages (they are large and optional); `arniko lab` shells to them. Optional peer dependencies, never hard ones.
- **PyPI:** `arniko` is the umbrella Python package. It depends on `lokahi` and on `arniko-ddm` with extras (`arniko[gate]`, `arniko[decide]`, `arniko[bounds]`, `arniko[all]`). The decision model **must** be renamed from `arniko` to `arniko-ddm` before either is published - the DDM is not the umbrella.
- **Hetu** stays its own artifact (it has a subnet and an independent verifier role); Arniko invokes it and never reimplements its scoring.
- **Versions** stay independent per package. The umbrella pins a tested range in `suite.json` (a lock), and `arniko suite doctor` reports drift.
- **Publish now?** No. Nothing is published from this decision; the rename and the umbrella packaging land first, with a release train after the pilot gate (per 0035's neighbours in the release rules).

### The CLI surface

```
arniko suite                      # table: module, status, version, how to install the rest
arniko suite doctor               # probes each module and exits 1 when a required one is missing
arniko suite --json               # the same, machine-readable
arniko gate -- <lokahi args>      # runs lokahi, propagates its exit code; refuses (exit 2) when absent
```

Every other command keeps its current name and flags. `arniko gate` is a thin, fail-closed executor: no shell, argv passed verbatim, exit code propagated, and a named reason when the binary is absent.

### Migration

1. Rename the DDM distribution `arniko` → `arniko-ddm` (its import name `ddm` stays); update its script `arniko-conformance` → `arniko-ddm-conformance`. Before any PyPI upload.
2. Reserve `arniko` on PyPI for the umbrella; reserve `@dirgha/arniko` (already held) on npm.
3. Docs: every page that says "install lokahi to gate an agent" gains "or run `arniko gate`"; Lokahi's CLI stays supported but is documented as the module, not the front door.
4. URLs stay where they are (`dirgha.ai/docs`) with a redirect table; no repo is merged into another.
5. Add `src/suite` to the module contracts, ownership map and test policy (this change does).

## Alternatives rejected

- **One giant repo (monorepo merge).** Would destroy Lokahi's PyPI release cadence, Hetu's independent verifier role, and the lab packages' size. Rejected.
- **Arniko as a thin wrapper only**, with Lokahi as the real gate front door. Leaves the buyer with two installs and the name collision. Rejected.
- **Rename Arniko instead** (e.g. keep `arniko` for the DDM and call the scanner something else). The scanner is the established product with an npm package and docs; the DDM is the newcomer. Rejected.
- **Publish the umbrella now.** The DDM still claims the name; publishing would entrench the collision. Rejected.

## Consequences

- A user installs one thing (`@dirgha/arniko` or `arniko`) and discovers the rest with `arniko suite`.
- A missing module is reported, never silently skipped: `arniko gate` without Lokahi refuses with a named reason (fail-closed, in the spirit of `src/scanners/execution.ts`).
- The DDM rename is a breaking change for the DDM's own users - accepted, it is pre-1.0 and unpublished.
- `arniko` on PyPI is no longer the DDM's name; any code doing `pip install arniko` for the decision model must move to `arniko-ddm`.
