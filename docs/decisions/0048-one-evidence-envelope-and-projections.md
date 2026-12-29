# 0048. One evidence envelope, thirteen sections, deterministic projections

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/report/`, `schema/evidence-1.schema.json`, `tests/contract/evidence.test.ts`, `tests/contract/evidence-projections.test.ts`, `docs/enterprise-report.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Enterprise buyers ask for framework reports: EU CRA, IEC 62443-4-2, NIS2 and others. Nine disconnected generators would disagree about one scan. The regulatory header research and the Neon sign-off of 29 December 2026 settled one shared envelope with framework views over it.

## Decision

`dirgha.evidence/v1` is one canonical JSON envelope with twelve core sections and the appendices. `schema/evidence-1.schema.json` is the contract and `src/report/evidence.ts` builds it. Framework views and the Executive 360 dossier are deterministic projections over the envelope.

Seven acceptance gates run on every build and throw on a violation. The schema
stays internal until the first paid pilot validates the field names.

## Consequences

- Allowed: one envelope, many framework views, one canonical digest.
- Forbidden: a framework generator that reads a scan directly, a control marked
  compliant from an absent finding, and a public schema URL before the pilot.
- Cost: every projection carries the envelope's evidence references.

## What would reverse this

An enterprise buyer validating the field names would allow the Apache-2.0
publication under the `dirgha.receipt/v1` family.
