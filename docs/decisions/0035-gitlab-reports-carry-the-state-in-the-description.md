# 0035. GitLab security reports carry the state in the description

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/exporters/`, `schema/external/`, `docs/formats.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

GitLab's Security Dashboard reads a SAST report and a Secret Detection report.
Both have published JSON schemas (MIT, tag v15.2.5). Neither schema has a field
for Arniko's six finding states or for a suppression.

The product rule is that every machine format carries the state of every
finding it reports. A report that dropped the state would present an `unknown`
row and a `reachable` row as the same claim.

The secret detection schema also requires `location.commit.sha` on every
vulnerability. A directory scan outside a git checkout has no commit to name.

## Decision

`gitlab-sast` and `gitlab-secrets` are scan formats validated against the
vendored v15.2.5 schemas. Each vulnerability description ends with
`[state: <state>]`. A suppressed finding stays in the report, and its
description names the suppression kind and reason. The secret report carries
secret findings only. When the target is not a git checkout, `location.commit.sha`
is forty zeros, documented as a placeholder. The CLI reads the commit from
`git rev-parse HEAD` when the target is a git checkout.

## Consequences

- A GitLab pipeline can upload either report as an artifact and the schema
  accepts it.
- GitLab shows a suppressed finding as a vulnerability whose description names
  the suppression. GitLab has no suppression field to map it onto.
- A secret report from a non-git directory carries a placeholder sha that names
  no commit.
- The formats are deterministic: a document with no timestamps gets the epoch,
  never the wall clock.

## What would reverse this

A GitLab schema field for a finding state or a suppression, or a contract field
that carries the scanned commit so the exporter does not need the CLI to read it.
