# 0007. A licence gates the run, not the adapter

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/scanners/`, `NOTICE`, `docs/docker.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

Arniko invokes other tools as processes. Most are permissive and the licence has
nothing to say about Arniko. Two do change things.

Bearer CLI is Elastic License 2.0, which forbids offering the software to third
parties as a hosted or managed service. CodeQL's terms restrict automated
analysis outside open-source codebases.

The commercial risk is not running them. It is running them on Arniko's own
infrastructure for a customer. A licence position that lives in a document nobody
reads at runtime is not a gate.

## Decision

Every registry entry in `src/scanners/index.ts` carries its licence
(`src/scanners/licensing.ts`), and one gate reads it. A deployment declares
itself with `ARNIKO_DEPLOYMENT` (`hosted` | `self-hosted`, default
`self-hosted`). A hosted deployment does not run a scanner whose licence does not
permit it. It reports that scanner as `skipped` with the licence named in the
reason.

It marks it `runsInThisDeployment: false` in `/coverage`. It reports it
unavailable in `/health` with the same detail rather than as a missing install. A
scanner with no licence record is not run by a hosted deployment either: a
missing record is not permission. An unrecognised deployment value throws at
startup, because a typo that silently chose the permissive branch is the failure
that matters.

## Consequences

- Every non-permissive adapter carries a written position on hosted use in
  `NOTICE`, including the ones that are permitted, because a customer's legal
  review asks about all of them.
- The self-hosted default runs everything, which matches how the product is sold
  to on-premise customers.
- A new licence is a field on an entry plus a paragraph in `NOTICE`, not a name in
  a list somewhere in a route.

## What would reverse this

A hosting arrangement with an upstream vendor would flip one entry's `hostable`
value. That means a commercial licence for Bearer or a GitHub Advanced Security
subscription for CodeQL. The agreement is recorded in `NOTICE`. The gate stays.
