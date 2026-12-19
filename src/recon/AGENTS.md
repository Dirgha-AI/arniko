# `src/recon/` — surface mapping

## Purpose

Map a web target's surface under a mandate: crawl its HTML, discover its
OpenAPI document and GraphQL introspection when present, and predict the
endpoints its source declares. Three lists, kept apart: `observed` (fetched,
state `present` at most), `predicted` (declared in source, `predicted`), and
`unreachable` (not fetched, with the reason).

## Invariants

- **Every fetch goes through `fetchInScope`, verdict first.** No request is
  sent until the injected predicate allows it; a deny discards any response
  body and records `scope-denied (<reason>)` in `unreachable`. The default
  judge (`judgeFromMandate`) reads the mandate's plain fields fail-closed and
  does not verify the signature — inject a verified predicate when one exists.
- **Observed is `present`, never `reachable`.** Only an oracle promotes a
  finding; a 200 is evidence a surface exists, nothing more.
- **Nothing vanishes silently.** Deny, timeout, 404, auth wall, budget and
  depth stops, cross-origin links, invalid documents and a graph that would
  not build all land in `unreachable` with a reason code.
- **Same-origin, budgeted crawl.** Links are followed only on the start
  origin, to `maxDepth`, within a total `maxRequests` budget shared with the
  discovery probes. Forms are recorded, never submitted.
- **Prediction reuses `src/graph`.** `RouteRec`s and resolved HTTP entries
  (including Next.js file conventions) are read from the graph; there is no
  second route extractor here. CLI entries are excluded — a command is not
  an HTTP endpoint. Predicted operations already observed live (template-
  aware) are dropped from `predicted`.

## Tests

```bash
node node_modules\vitest\vitest.mjs run tests/recon
```

- `tests/recon/recon.test.ts` — inline fixture server: link extraction,
  scope-denied reporting, forms not submitted, verdict-first deny bodies,
  default-judge fail-closed, depth/budget stops, OpenAPI + GraphQL
  normalisation, absent-surface reporting.
- `tests/recon/predict.test.ts` — RouteRec normalisation, Next.js entries,
  template-aware observed filtering, and indexing a real tree via the graph.

## Owner

Department 3 — Verification and proof. Its failure mode is a surface map that
reads a failed fetch as an absent route.

## Never

- Never call the global fetch outside `createFetchInScope`, and never use a
  response whose verdict was deny.
- Never label anything `reachable` from recon, and never deduplicate a
  predicted operation into `observed`.
- Never treat a probe 404 as "no API here" without an `unreachable` entry.
- Never write a second route extractor; extend `src/graph` instead.
