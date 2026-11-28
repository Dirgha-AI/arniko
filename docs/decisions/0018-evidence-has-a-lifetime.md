# 0018. Evidence has a lifetime, and a surface must say when its was gathered

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/lsp/`, `src/ci/`, `src/api/`, `src/operator/`, `src/exporters/`, `docs/lsp.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

A scan document describes one tree at one moment. Every surface that shows a
finding shows evidence about that tree, and the person reading it is looking at a
tree that may already have moved.

The language server produced the case. `src/lsp/server.ts` ran a proof and kept
the verdict in an overlay keyed by finding id. A finding id is derived from the
scanner, the rule, the file, the line and the title (`src/contract/normalise.ts`),
and it does not change between runs. The overlay therefore survived the next
analysis and kept the editor printing `Exploitable` — at error severity — over a
finding the current document called `present`.

The proof was true when it was written. It was false one analysis later, and
nothing in the type said so. An independent review found it; the fix records the
proof against the analysis it belongs to and drops it when that analysis is
replaced.

Four other surfaces carry the same shape and none of them is safe by accident:

- **The CI comment** (`src/ci/comment.ts`) is posted once and read for days. It
  says what the head commit held, and a reader arriving after two more pushes is
  reading history unless the comment says which commit it describes.
- **The server's history route** (`src/api/routes.ts`) serves stored documents.
  A row is as old as its scan, and a client paging it has no way to tell a
  five-minute-old row from a five-day-old one from the fields it carries.
- **The operator's status** (`src/operator/`) reports what the last run examined,
  on a resource that outlives the run.
- **The exported formats** (`src/exporters/`) are projections of a document that
  leaves the process. A SARIF file in an audit folder is evidence about a commit,
  and a reader has to be able to name the commit.

## Decision

A surface that shows a finding carries the identity and the time of the evidence
behind it. A surface that cannot name them does not present the evidence as
current.

Concretely: the contract document already holds `scan.id`, `scan.startedAt`,
`scan.target` and `engine.version`. A projection either carries them into what a
person sees, or says in its own words that the evidence predates the tree in
front of them. Evidence that is about an older revision is labelled as
older, never silently refreshed.

## Consequences

- Allowed: a surface that shows a finding without a timestamp **if** it also marks
  the finding as of an earlier state, as the editor's stale warning does.
- Forbidden: caching a verdict from one analysis and rendering it as the answer to
  the current tree. `src/lsp/server.ts` does this nowhere now; the same rule binds
  a future cache in `src/api/`.
- Forbidden: a stored or cached document served without the scan it came from.
- Cost: one line of text on every surface that shows a finding. The editor pays it
  in the coverage banner, which now names the analysis time, and in the evidence
  page. The CI comment and the history route pay it when they are next touched.

## What would reverse this

If a surface could subscribe to the tree rather than to a document, the time would
stop being the best available statement of freshness. A watch that invalidates a
finding the moment a file it names changes would do that. The rule that an old
verdict is never rendered as a current one would stay.
