# 0006. Exposure is measured from manifests, and unknown is 0.5

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/context/`, `src/scoring/`, `docs/context.md`
- **Decision owner:** Department 6 — Corpus and benchmark

## Context

The exposure factor decides whether a finding is worth acting on. It is the one
input most likely to be guessed. Three guesses were available: assume internal
(0.1), assume internet-facing (1.0), or ask for cloud credentials and read the
real topology. The first two make the number meaningless, and the third is
unavailable to the on-premise, air-gapped customer this product is sold to.

## Decision

Exposure is measured from files in the repository: Kubernetes manifests,
docker-compose files and Dockerfiles. There is no cloud API, no cluster access and
no runtime telemetry.

A file no manifest claims scores **0.5, not 0.1**. From inside the tree, "no
deployment found here" and "deployed outside this repository" look identical, and
a low number would read as safety. An authentication gate is recorded beside the
factor rather than applied to it. A mesh sidecar changes nothing, because an Istio
sidecar in PERMISSIVE mode accepts plaintext.

## Consequences

- The factor is reproducible offline and the evidence is a file the customer can
  read.
- Unclaimed code is `unknown`, which is a worse and more honest score than
  `internal`.
- A public Ingress with an auth annotation is still 1.0; the gate's strength is
  listed so a reader can judge it, not so the number can be reduced.
- Services defined only in a platform repository outside this tree stay unknown,
  and the documentation says so.

## What would reverse this

A deployment descriptor format customers actually adopt (a published service
inventory), which would let the mapping be configured rather than discovered. It
would raise the share of `measured` factors; it would not change the unknown
default.
