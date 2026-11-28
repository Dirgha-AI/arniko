# 0004. Reachability is a state with a path, not an absence claim

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/graph/`, `src/judge/`, `src/scoring/`, `src/contract/`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

Every finding arrived flat: a rule id, a severity, a file, a line. Nothing in the
pipeline knew whether the code at that line could be reached, so a `exec` inside
an uncalled admin helper and one behind `POST /run` looked identical. The obvious
fix is to ask a graph and trust it. That fix has a failure mode worse than having
no graph.

The measured repositories leave 59% of repo-internal calls unresolved, so a
function behind an unresolved edge would be reported `unreachable` wherever it
actually sits. An absence claim from an incomplete analysis looks like a
considered verdict, which is the worst defect this product can ship.

## Decision

The graph answers four states and no fifth. The first is `exploitable`, a proven
value path. The second is `reachable`, a call path the entry point reaches with
the value path unproven. The third is `unreachable` and the fourth is
`not_analysed`, whose reason always begins with `unknown:`.

A state of `unreachable` is only produced from a completed analysis over resolved
edges, and the documented reading of it is "the graph found no route", never "no
route exists". The scan maps these onto the contract as: graph `exploitable` →
`reachable` with a path, graph `reachable` → `present`, `unreachable` →
`unreachable`, `not_analysed` → `unknown` with the graph's reason.

## Consequences

- An unresolved call passes its arguments through, so taint dies at no wrapper.
  That can produce a false `exploitable` through an unresolved sanitiser; the
  path names the wrapper so a human sees the assumption.
- Adding bindings is not progress by itself. Measured on the same indexes,
  name-unique inference bound 1,603 more calls and recovered neither of the two
  known misses. It also took `exploitable` from 1 to 10. Three of those nine new
  claims were spot-checked and found plainly wrong. A name match is not a call
  edge, which is why a binding is data and its route is capped at `reachable`.
- A resolver change bumps `RESOLVER_VERSION`, because an incremental rebuild
  otherwise answers with the previous resolution.
- The index lives with the repository (`<target>/.arniko/graph.db`), so a build
  and a trace of the same target read the same file.

## What would reverse this

A binder or model layer whose proposals are independently verifiable and measured
against a labelled set, raising binding capacity without raising false
`exploitable` claims. Even then the four states stay; what changes is how many
edges are resolved.
