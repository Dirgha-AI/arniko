# 0036. Reflected output is proved by a `contains` expectation, not by a canary

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/oracle/`, `rules/dast/`
- **Decision owner:** Department 3 - Verification and proof

## Context

The reflected-XSS seed plants an HTML payload and expects the unescaped string back. A canary is a fixed token: HTML-escaping changes the surrounding markup but not the token, so a canary-shaped value cannot discriminate escaped from unescaped output. The canary oracle correctly refused a value that was not a canary, and the seed was left unprovable.

## Decision

Reflected output is a differential probe with `expectedDifference: 'contains'` and a `expectedLiteral`: the literal payload must appear verbatim in the candidate body and not in the baseline. A canary stays exactly `arniko-cny-<8hex>-<32hex>` and is used only to track a value we planted, never to test how it was rendered.

## Consequences

- `rules/dast/reflected-xss/` declares the `contains` expectation with the payload as the literal.
- Escaped output is `inconclusive` for a `contains` probe, never `proved`.
- The fixture's reflected seed is a differential case, not a canary case; `seed.json` says so.
