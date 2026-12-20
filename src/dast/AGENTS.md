# `src/dast/` - declarative attack packs

## Purpose

Loads and validates the declarative attack packs under `rules/dast/`. A pack
declares the probe, the oracle that decides it, and the fixtures that prove the
pack itself (a vulnerable case, a hardened twin, an absence case).

## Invariants

- **A pack without an oracle is refused.** `load`/`validate` reject any pack
  whose probe declares no oracle, or an oracle outside the closed `OracleKind`
  list, with a named reason rather than a throw.
- **A pack carries its own proof.** Every pack ships a vulnerable fixture, a
  hardened twin and an absence case; a pack missing its twin is rejected.
- **No execution here.** This module only parses and validates; running a probe
  is the oracle runner's job.
- **A pack id is stable and namespaced**; the same id twice is an error.

## Tests

`tests/dast/packs.test.ts`.

## Owner

Department 1 — Scanners and adapters.

## Never

- Never default a missing oracle to something permissive.
- Never accept an unknown oracle kind.
- Never add an attack probe that has no deterministic oracle behind it.
