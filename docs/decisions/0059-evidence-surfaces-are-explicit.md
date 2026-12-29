# 0059. Evidence surfaces are explicit

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/evidenceBoundary.ts`, `docs/evidence-boundary.md`
- **Decision owner:** Arniko product owners (Department 1 — Triage; Department 2 — Contract)

## Context

A local result describes the source and analysis that produced it. A CI result also
analyses local files. Neither proves that a remote service holds the same findings.
An import can carry both native and external observations without establishing
their provenance. This record does not assume connected-repository HTTP routes:
`src/api/routes.ts` and `src/app.ts` provide no such routes in this tree.

The graph records path- or digest-derived cache locations and per-file SHA values.
Its traces and coverage concern local analysis, not a remote provider or account.
CI records revisions and rule-configuration hashes, not hosted evidence. Under
ADR 0042, a local deliberation cannot change the native counterpart of an imported
external finding. Combining these identities therefore needs an explicit boundary.

## Decision

A caller declares `local`, `ci`, or `connected`. `evidenceBoundary.ts` is a pure
assessment of supplied metadata, exported from the package root. It has no network,
filesystem, credential, or environment access. It reuses scan, coverage, graph-file,
CI-revision, and external-finding-identity types. A connected account is named by
an identifier and tenant, not inferred from a local deliberation actor. An absent,
null, or unsupported runtime surface cannot fall back to native evidence; it
returns `complete: false` with `surface_unknown` rather than invented provenance.

Local and CI evidence require a completed native scan and two well-formed source
identities. Their path target, available VCS revision, and optional file paths and
hashes must agree. A non-null revision or a non-empty file list supplies identity;
a path alone does not. Changed source is `native_source_changed`, while malformed
or absent scan identity is `native_scan_identity_unknown`. Matching same-format
content hashes shows content equality, not authorship or authenticity. Neither
observation is a fresh reading of a working tree unless the caller supplies one.

Local and CI evidence each require that scan's coverage, even when CI records an
external upload. Coverage must have a `ready` graph and consistent accounting.
Named unanalysed groups make it `local_coverage_incomplete`; missing, malformed,
or unfinished coverage makes it `local_coverage_unavailable`. Those unknowns
remain distinct. External upload values `absent`, `recorded`, and `unknown` are
caller-supplied descriptive metadata, not connected evidence or a scanned result.

Connected evidence requires its own non-empty provider, source revision, account,
and tenant. Native identity carried by an import fills none of those fields. The
guard checks presence and shape, not authentication, access, or a remote scan.
A `complete: true` result means that required supplied metadata is present and
consistent; it does not attest a connected repository, its audience, or a finding
state. Missing fields retain their separate named unknown codes.

The pure guard is not wired into CLI, HTTP, provider, uploader, or session paths.
This decision does not implement or claim a connected-repository route, service,
provenance enforcement, or finding mutation.

## Consequences

Consumers can distinguish evidence origin and inspect `complete`,
`localCoverage`, `externalUpload`, and named `unknowns` without merging surfaces.
These values do not establish an absent finding. The caller must collect current
source observations and honest coverage. Future connection work must supply its
own provider and account evidence; changing finding state or identity needs
another decision. Reconsider this boundary if graph provenance or actual connected
analysis supplies independently attested provider, account, and revision evidence.
