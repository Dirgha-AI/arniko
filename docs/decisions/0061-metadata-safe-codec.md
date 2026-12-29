# 0061. Rule metadata is opaque, bounded plain data

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/extensions/`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

Rule authors retain metadata for their own records, including compressed dotted keys. A flat scalar record cannot retain nested authoring data, while an unchecked object can contain a cycle, non-finite YAML number, accessor or prototype-sensitive key. Accepting partial input would let a rule collection continue without the requested author data.

## Decision

Validate and copy rule metadata into null-prototype objects with recursively key-sorted maps. Accept only finite numbers, strings, booleans, null, arrays and distinct plain-object string keys. Reject derived-property keys. Count a maximum of 1,024 retained entries and containers: one for each container, including the root map, plus one for each own property or reserved array entry. Separately limit a rule to 16 retained containers and a UTF-8 key to 256 bytes. Report invalid input in the existing collection issue channel, with the source and exact `rules.N` path. Accessors must never run.

Metadata is opaque author data. The codec assigns it no language, file or execution meaning; computed severity reads only the separately configured `likelihood` and `impact` levels.

## Consequences

- Nested data and array order survive; object keys are deterministic. Inputs cannot inherit meaning from a prototype chain.
- Proxy descriptor keys must agree across observations; author accessors never execute, and hostile inspection rejects the entire collection.
- The entire collection fails validation before execution rather than discarding unrecognized values.
- The limits reject host objects and cyclic or excessive input rather than consuming unbounded recursion or collection resources.

## What would reverse this

A published extension-data schema with a different supported value domain and explicit cross-language canonicalization.
