# 0049. Native rule severity may be derived from configured likelihood and impact

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/extensions/`, `tests/extensions/`, `docs/extensions.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

ADR 0043 made a rule collection a native document with an author-assigned
severity. A rule author needs to declare likelihood and impact without having a
structural-pattern engine invent more inputs. Both are configuration, not
platform observations. Accepting a partial pair, combining one with a literal,
or leaving the word `computed` on a finding would conceal which severity was
actually applied.

## Decision

A native rule may declare `severity: computed`, with both `metadata.likelihood`
and `metadata.impact` from `low`, `medium` and `high`. The pair may instead
replace an omitted severity; omission without any computed input retains the
existing invalid-severity behavior. Existing literal spellings and their native
mappings are unchanged. They cannot be combined with either computed input.

Use this fixed table, likelihood first:

| Likelihood | Impact | Native severity |
|---|---|---|
| low | low | low |
| low | medium | low |
| low | high | medium |
| medium | low | low |
| medium | medium | medium |
| medium | high | high |
| high | low | medium |
| high | medium | high |
| high | high | critical |

A missing, partial or unknown input is a collection error. Any invalid rule
keeps the whole collection from running. Only the concrete derived native
severity reaches `DeclarativeCheck`. A valid computed rule may use a non-empty
`metadata.description` of at most 16,384 UTF-8 bytes when its own description is
absent; the explicit rule description has priority. The general native and
check metadata codecs are unchanged; this decision adds no open-ended metadata
value or another derivation dimension.

`arniko.check/1` does not gain computed severity, and its required description
does not gain the native metadata fallback. Risk factors, reachability and
finding evidence continue to come from their established providers. Neither
configured likelihood nor configured impact is a risk factor or a substitute
for measured provenance.

## Consequences

- `parseRuleCollection` and `loadCheckSet` derive the two configured inputs;
  the public loader executes only a fully validated literal or concrete derived
  severity for the two named dimensions.
- Matrix coverage, legacy literal behavior, incomplete/conflicting inputs,
  descriptions and the check-document control live in
  `tests/extensions/severity-interface.test.ts`, with real loader execution and
  zero executed checks on an invalid collection.
- Any new dimension, partial-input default or general metadata codec change
  requires a new decision rather than silently changing this matrix.

## What would reverse this

Separately versioned rule metadata with a broader, validated derivation model
whose inputs and provenance have their own executed tests.
