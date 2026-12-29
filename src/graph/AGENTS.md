# `src/graph/` — code graph and reachability

`src/graph/README.md` is the long design document: what is parsed, how binding
works, the measured approximations, and the CVE experiments. Read it before
changing behaviour here. This file is the contract.

## Purpose

Parse a repository with tree-sitter, build a call graph and a value-flow graph,
and answer one question per finding: is the sink reachable from an entry point,
and by what route? Deterministic, no model, every answer either backed by a path
or explicitly unable to answer.

## Invariants

- **Four states, one reason string.** `exploitable` (a proven value path),
  `reachable` (call path only), `unreachable`, `not_analysed`. The
  `not_analysed` reason always begins with `unknown:` so a consumer can filter it
  without parsing prose.
- **`unreachable` requires a completed analysis over resolved edges.** An
  unresolved call is not a missing edge, and the README states plainly that
  `unreachable` means "the graph found no route", never "no route exists". A call
  that names no function at all — a callee read from a table or held in a local,
  `HANDLERS[kind](x)`, `(table[k] ?? fallback)(x)` or `runner =
  install_from_ref; runner(ref)` — is recorded with no candidate, and one of
  those in reachable code makes every absence claim unsupportable: the answer is
  `not_analysed` with the sites named. The test is the callee's shape: only a
  function literal with its body in the same file is an immediately-invoked
  function. A call to an external name (`print`, `res.send`, `[…].sort`,
  `new Date(…).getTime`, `readFile(…).then` or `table[...].indexOf` with no repo
  function of that name) is not one, and a function it is handed by name gets an
  edge from the caller. In `'a' + config.get<T>(k)` the callee is the right-most operand.
- **An unresolved site protects everything below its candidate.** The site's
  candidate is not the only function it could reach: control continues into that
  function's own calls. Keying the site by the candidate alone left a sink one
  call deeper answering `unreachable`.
- **The module body of a reached file runs.** A file the program reaches is a
  file it imports, and importing it executes the module-level code before any
  function in it is called. Module functions of reached files are seeded with the
  entry points, so module-level sinks answer `reachable` rather than
  `unreachable`, and dynamic sites there are not discarded at read time.
- **The open-site gate is repository-wide, and that is the trade.** One call
  through a value makes every absence claim in the repository unsupportable, not
  only the claims under the function that holds it. A call through a value could
  in principle name anything here, so this is the honest answer, and it is also
  why a Python or JavaScript tree with one dispatch table answers `not_analysed`
  everywhere instead of `unreachable`.
- **C and C++ bind by linkage, not by name alone.** A free function is visible
  to every translation unit, so a call binds to the one definition with that
  name _when that definition has external linkage_. A `static` function, or one
  inside an anonymous namespace, belongs to its own file; binding another file's
  private function is a wrong edge, and a wrong edge is a path that does not
  exist. A member call the resolver cannot place is a call through a value, not
  an external call, because in C a member call is a field.
- **Declared types and scoped evidence place a call; a name guess does not.**
  PHP types, scoped values, call sites, C fields, Python chains (decision 0035).
- **Cairo is bounded static-source extraction, not an absence claim.**
  `parse/cairo.ts` emits local structural records and parse diagnostics without
  expanding macros, inferring entry points, or resolving namespaced/dynamic
  dispatch. Do not reuse another language's source or sink table for Cairo.
- **A tree with no `main` is a library, and its exports are its entries.**
  Exported symbols are entries with `paramsTainted: false`: control enters there,
  and the caller's data is not proven. A sink inside one is `reachable`, never
  `exploitable` on the strength of the export alone.
- **A binding is data, and an inferred edge halves the claim.** A target chosen
  by `--bind unique` or by a binder is recorded in `path.inferredEdges`; a route
  through one is `reachable` at most, never `exploitable`. The resolver may fail
  to resolve; it may not guess ("first file sorted", "the only candidate").
- **The index belongs to the repository, not the working directory:**
  `<target>/.arniko/graph.db`. The MCP server is the one exception and indexes
  into `$XDG_CACHE_HOME/arniko/graph/<target key>`, because its tools are
  advertised read-only. When the cache would sit inside the target, the analysis
  reports `mcp_index_inside_target` and findings stay `present`.
- **A handler factory's entries are what it returns, never the factory.**
  `app.use(login())` runs `login` once at registration; the request runs the
  literal it returns (`FuncRec.returnedBy`). An unresolved factory gives no
  entry. Every handler of a registration is an entry, so Express's `next()` in
  one is the router, not a value (decision 0028); `next` elsewhere stays open.
  `tests/graph/express-factories.test.ts` covers these and the above.
- **A parse change bumps `PARSER_VERSION`; a new record field, `RECORD_VERSION`.**
  Parse rows are reused by SHA, so a resolver bump alone never reparses them.
- **A resolver change bumps `RESOLVER_VERSION`** (`indexer.ts`), which is part of
  the index signature. Without the bump, an incremental rebuild keeps answering
  with the previous resolution. `GRAPH_PROVIDER_VERSION` (`provider.ts`) does the
  same job for the contract's provenance record.
- **`node:sqlite` is loaded lazily.** Commands that never touch the graph do not
  load it; a missing builtin exits with a clear message, not a stack trace.
- **The scan asks the graph; the graph never asks the scan.** One seam,
  `provider.ts`, implementing `ReachabilityProvider`.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/graph tests/e2e/graph.test.ts tests/graph/scan-contract.test.ts
```

`tests/graph/reachability.test.ts` covers the four states in both languages,
cross-file parameter flow, callbacks, framework entries, incremental indexing
including a deleted file, and the `not_analysed` path when a repository has no
entry points. Tests skip when `node:sqlite` is absent.

**There is no coverage floor for this directory yet.** The figure has to come
from the runner, not a local run; `vitest.config.ts` records that as a comment.
Adding one is an open item in `docs/testing.md`. Cairo's focused conformance
command is `pnpm exec vitest run tests/graph/parse/cairo.test.ts`; parsing a
Cairo file never implies an effect or nonlocal-dataflow claim.

## Owner

Department 2 — Code graph and analysis. Its failure mode is an absence claim
built on a missing edge, which looks like a considered verdict.

## Never

- Never claim `unreachable` from an unresolved edge, an unindexed file, or a
  repository with no discovered entry points.
- Never let an inferred edge produce `exploitable`, in the graph or downstream.
- Never write the index into a directory the caller asked to scan from the MCP
  tools.
- Never raise the number of bound calls as a goal in itself; the README shows
  that name-unique inference adds 1,603 bindings and nine false `exploitable`
  claims while recovering no true positive.
