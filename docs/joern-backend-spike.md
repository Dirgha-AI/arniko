# Joern as an alternate CPG backend: spike report

Status: spike report only. No code changes ship with this document.
Base: `dd28d5f` on branch `ux5/arniko`, from `gitea/ux4/arniko`.
Date: 2026-12-07. Roadmap item: T-356 spike, sprint S2, lane ux5.
Scope limits: no Joern artifact was fetched for this spike. No Joern process ran. Every Joern claim carries a `[verify]` tag until someone checks it against a pinned Joern release.

## Answer in brief

The current graph already has the seam a Joern backend needs. The seam is `ReachabilityProvider`.
A Joern provider can answer the same per-finding question. J0 keeps deciding states.
The scan contract does not need to change.

Recommendation: run one bounded C trial first. Change no source code yet.
If the trial passes, build option (a): an opt-in sidecar provider for C only.
The tree-sitter provider stays as the default and as the fallback.
Option (c), replacing the index entirely, is argued against below.

## 1. Where the graph is built and indexed today

### 1.1 Build pipeline

The graph lives in `src/graph/`. The public surface is `src/graph/index.ts`.
The directory holds 28 TypeScript files and about 20,000 lines.
The pipeline has four stages: parse, resolve, store, trace.

**Parse.** One tree-sitter extractor per language reads each file alone.
The extractors live in `src/graph/parse/`; for example `typescript.ts` and `python.ts`.
Each extractor returns a `ParsedFile` record (`src/graph/types.ts`).
No extractor needs knowledge of any other file.

**Resolve.** `src/graph/build.ts` binds calls and derives the repo-wide graph.
Its `Resolver` class binds a call to one function by import, class, and name rules.
`assembleGraph` then derives call edges, value edges, entries, and sinks.
A forced binding can override the resolver through `ResolverOptions.bindings`.

**Store.** `src/graph/store.ts` holds the index in SQLite through `node:sqlite`.
The `parsed` table stores one JSON record per file.
The derived tables store the resolved graph. A trace reads derived tables only.

**Trace.** `src/graph/trace.ts` answers reachability for one finding line.
The `Tracer` class runs a call-graph search and a separate value-flow search.
Only a proven value path earns the graph state `exploitable`.
The CLI annotation path adds that state through `annotateFinding` in `src/graph/classify.ts`.

The indexer orchestrates all four stages in `buildIndex` (`src/graph/indexer.ts`).
It walks the tree, hashes files, parses only changed files, and re-resolves cheaply.
Three version constants guard reuse: `PARSER_VERSION`, `RESOLVER_VERSION`, and `RECORD_VERSION`.
A bump of any constant invalidates the matching layer of an old index.

### 1.2 Languages modelled today

The `Lang` union in `src/graph/types.ts` lists fourteen languages.
The list is: TypeScript, JavaScript, Python, Java, Go, Ruby, PHP, Kotlin, Scala, C, C++, C#, Swift, and Rust.
File selection lives in `src/graph/languages.ts` (`langOf`, `shouldSkipDir`, `shouldSkipFile`).
The walk skips `node_modules`, `dist`, `vendor`, `.venv`, `tests`, and similar trees.
Unmodelled source files still enter the coverage census with a reason.

### 1.3 Index format

The store is one SQLite file. `GraphStore` in `src/graph/store.ts` owns the schema.
The schema defines these tables: `meta`, `file`, `parsed`, `fn_node`, `entry`, `sink`, `call_edge`, `value_edge`, and `unresolved_call`.
The `meta` table records parser, resolver, and record versions.
The `file` table records path, language, SHA, size, and parse errors.
The `parsed` table records the full `ParsedFile` JSON per file.
The derived tables record functions, entries, sinks, and edges per file.
`loadGraph` rebuilds the in-memory `Graph` shape from the derived tables.

Incremental behaviour matters for any alternate backend. The measured warm rebuild costs 0.30 seconds.
The measurements come from `src/graph/README.md`, on 96,550 lines of TypeScript.
A cold full index on the same tree cost 3.97 seconds there.
The warm win comes from SHA-based parse reuse in `buildIndex`.

### 1.4 Index location and environment config

One resolver owns index location: `indexLocation` in `src/graph/index-location.ts`.
The constants are `GRAPH_INDEX_DIR = '.arniko'` and `GRAPH_DB_FILE = 'graph.db'`.
The environment override is `ARNIKO_GRAPH_INDEX`.
Precedence runs: explicit db file, explicit root, environment root, then `<target>/.arniko/`.

A scan does not write inside the scanned tree by default. `openScanGraph` in `src/graph/scan.ts` decides.
It prefers an explicit index root, then an index a `graph build` already wrote in the tree.
Otherwise it uses a per-target directory under the user cache.
That cache root is `$XDG_CACHE_HOME/arniko/graph/<hash>`, else `~/.cache/arniko/graph/<hash>`.
The read-only MCP path uses the same cache rule through `processIndexLocation`.

| Knob | Where defined | Effect |
|---|---|---|
| `ARNIKO_GRAPH` | `src/graph/scan.ts` (`GRAPH_ENV`) | `0`/`off` disables graph analysis for the process |
| `ARNIKO_GRAPH_INDEX` | `src/graph/index-location.ts` (`GRAPH_INDEX_ENV`) | Sets the explicit index root |
| `XDG_CACHE_HOME` | `src/graph/scan.ts` (`graphCacheRoot`) | Sets the cache root for scan-built indexes |
| `--graph` / `--no-graph` | `src/cli.ts`, `src/ci/scan.ts` | Forces the graph on or off for one run |
| `--graph-index` / `--db` | `src/graph/cli.ts`, `src/cli.ts` | Names the index root or file for one run |

The graph-on decision also needs `node:sqlite`. `sqliteAvailable` in `src/graph/store.ts` probes it lazily.
Without SQLite, `resolveGraph` reports reason `sqlite_missing` and the scan continues unanalysed.

### 1.5 The exact seam for an alternate backend

The primary seam is the `ReachabilityProvider` interface in `src/judge/types.ts`.
Its only method is `probe(query)`, returning a `Promise<ReachabilityResult>`.
The query carries finding id, scanner, rule, file, line, and title.
The result is a five-way union: `analysed`, `inconclusive`, `not_modelled`, `not_located`, or `unavailable`.
An `analysed` result carries reachable, sinkConfirmed, and an ordered path of hops.

The current implementation is `GraphReachabilityProvider` in `src/graph/provider.ts`.
Its factory is `openGraphProvider`. Its scan-time factory is `openScanGraph` in `src/graph/scan.ts`.
`JudgementProtocol` in `src/judge/protocol.ts` holds the provider.
The deterministic judge J0 in `src/judge/j0.ts` converts each result into a verdict.
A provider error becomes `unavailable` with `attempted: true`, never an absence claim.

The mapping from graph vocabulary to contract vocabulary is fixed in `reachabilityFromTrace`.
A graph `exploitable` becomes contract `reachable` with `sinkConfirmed: true`.
A graph `reachable` becomes contract `reachable` with `sinkConfirmed: false`.
J0 then records `present`, not `reachable`, for the unconfirmed case.
A graph `unreachable` becomes `analysed` with `reachable: false`.
That state alone produces the unreachable verdict, with high confidence.

Call sites wire the provider through `openScanGraph` today. They are in `src/cli.ts`, `src/ci/scan.ts`, `src/benchmark/scan.ts`, `src/mcp/tools.ts`, `src/server.ts`, and `src/review/cli.ts`.
No call site names the tree-sitter store directly.
A new provider therefore plugs in at `openScanGraph` or behind the same factory shape.

Two secondary seams also exist. Both matter for the options in section 3.

The bindings seam feeds call-resolution facts into the existing resolver.
`IndexOptions.bindings` is a `Map<string, string>` in `src/graph/indexer.ts`.
`ResolverOptions.bindings` consumes it in `src/graph/build.ts`.
The CLI reads a bindings file through `--bindings` in `src/graph/cli.ts`.
The contract-side `Binder` interface in `src/judge/binder.ts` proposes one edge as data.
A path through a proposed edge stays marked as inferred hop by hop.

The parser seam feeds records into the existing resolver and tracer.
`buildIndex` dispatches per language to `parseXFile(path, source)` functions.
Each function returns one `ParsedFile`. A Joern-backed extractor could return the same shape for one language.
Resolver, store, tracer, and classifier would then run unchanged.

## 2. What Joern provides that the current index does not

A disclaimer first, because it bounds this whole section.
Nothing in this section was verified against a running Joern in this spike.
Claims come from prior knowledge of the Joern project (joernio/joern).
Each claim carries `[verify]` until checked against a pinned release README and licence file.

Joern is a JVM and Scala platform built around Code Property Graphs (CPG) `[verify]`.
A CPG combines syntax tree, control flow, and data dependence in one graph `[verify]`.
CPGQL is the Scala-based query language over that graph `[verify]`.
The dataflow layer answers reachability-by-flow queries over the dependence graph `[verify]`.
Exact traversal and flow API names need confirmation at the pinned version `[verify]`.

| Capability | Current Arniko graph | Joern `[verify]` |
|---|---|---|
| C preprocessing and macros | Raw tree-sitter parse; no preprocessor | Real C frontend with preprocessing `[verify]` |
| Call binding | Name, import, and class rules; no type inference beyond a few languages | Type-aware resolution for compiled languages when classpath data exists `[verify]` |
| Data dependence | Member-path symbol edges; no aliasing model | Dependence graph from the frontend; flow queries over it `[verify]` |
| Query surface | Fixed `Tracer` questions only | General CPGQL traversals, scriptable per question `[verify]` |
| Cross-language model | Fourteen hand-written extractors | One CPG schema across many frontends `[verify]` |
| Incremental reuse | SHA-based parse reuse; warm rebuild measured at 0.30 s | Whole-tree CPG build per tree `[verify]` |
| Entry-point models | Framework routes per language (Express, Spring, ASP.NET, and more) | No framework entry model by default; queries must define entries `[verify]` |
| Sink vocabulary | Thirteen sink kinds tied to scanner CWE ids | Sinks are defined per query, not a shared CWE table `[verify]` |

The language list needs the same caution. The frontend list below is from memory only.
No row in this table counts as verified scope for planning.

| Language | Arniko today | Joern frontend, from memory |
|---|---|---|
| C and C++ | `c`, `cpp` extractors | `c2cpg` `[verify]` |
| Java | `java` extractor | `javasrc2cpg`; older bytecode frontend `[verify]` |
| JavaScript and TypeScript | `js`, `ts` extractors | `jssrc2cpg` `[verify]` |
| Python | `py` extractor | `pysrc2cpg` `[verify]` |
| PHP | `php` extractor | `phpsrc2cpg` `[verify]` |
| Ruby | `rb` extractor | `rubysrc2cpg` `[verify]` |
| Go | `go` extractor | `gosrc2cpg` `[verify]` |
| Rust | `rs` extractor | `rustsrc2cpg`, maturity unknown `[verify]` |
| Kotlin and Scala | `kt`, `scala` extractors | Unknown; do not assume `[verify]` |
| C# | `cs` extractor | Unknown; do not assume `[verify]` |
| Swift | `swift` extractor | Unknown; do not assume `[verify]` |

Three gaps in the current graph are the honest case for a trial. Each gap is measured in this repo.

Parse coverage is the first gap. `docs/graph-c-baseline.md` measured real C trees.
The git tree parsed 599 of 993 modelled files whole. The zlib core tree parsed 1 of 26.
The jq tree parsed 27 of 50. Macros in syntactic positions cause most failures.
The file fails whole, because the grammar has no preprocessor.
Call binding inside parsed C files already runs at 93 to 99 percent there.

Resolution quality is the second gap. `src/graph/README.md` measured repo-internal call binding.
TypeScript bound 40.8 percent of internal calls on Directus. Python bound 29.5 percent on changedetection.io.
The document names registries, plugin hooks, and factory dispatch as the misses.
Those cases need type or registry information a name resolver cannot see.

Value-flow depth is the third gap. The tracer uses member-path prefix edges, with no aliasing model.
Unresolved calls pass arguments through, which can invent a taint path.
Second-order flow through a datastore is out of scope by design there.
A dependence graph with a real dataflow engine could improve the middle case `[verify]`.

Two current strengths have no Joern equivalent by default. Both are product behaviour, not parser quality.
Entry points encode framework contracts per language, in `src/graph/build.ts` and the extractors.
The tracer refuses an unreachable claim when an unresolved or open call site could carry control.
That guard lives in `src/graph/trace.ts`. A Joern backend must preserve an equivalent guard.
Without that guard, an absence claim can be fabricated from an incomplete graph.

## 3. Integration shapes, ranked

All three shapes share two constraints. The contract seam stays `ReachabilityProvider`.
A degraded backend must reproduce current behaviour exactly. Never claim clean from a failed backend.

Licence applies to every shape. Joern is Apache-2.0 to my knowledge `[verify]`.
Confirm the licence text and bundled dependency licences at the pinned version before any bundling.
Arniko itself ships under Apache-2.0 OR MPL-2.0 (`package.json`), so Apache-2.0 code is compatible in principle `[verify]`.

### Option (a): sidecar process behind the provider — rank 1

Shape. A new provider implementation answers `probe` from Joern facts.
On first use it loads or builds one CPG for the scan root. Later probes read cached facts.
A batch export script produces per-finding facts in one Joern run.
Each fact carries file, line, reachability, sink confirmation, and path hops.
The provider maps facts into `ReachabilityResult` through an adapter like `reachabilityFromTrace`.
The analysis id digests provider version, Joern version, file SHAs, and the fact set.

A narrower variant (a2) uses the bindings seam instead. Joern resolves unresolved calls only.
Those resolutions enter `IndexOptions.bindings` as forced bindings.
The existing resolver and tracer still decide every state.
Variant (a2) cannot fix C parse coverage. It only fixes binding misses.

Lifecycle. Detection probes the binary once, like the scanner adapters probe `--version`.
Precedent lives in `src/scanners/toolProcess.ts` and the adapter contract.
The process runs with a bounded timeout and a killed process tree on expiry.
The CPG cache lives outside the target tree, under the scan cache rules in `src/graph/scan.ts`.
Never place a CPG inside the scanned tree by default. The MCP read-only promise forbids it.
A single-flight load promise, copied from `GraphReachabilityProvider`, prevents duplicate builds.

Failure modes. A missing binary in auto mode falls back to the tree-sitter provider.
A missing binary under an explicit Joern request returns `unavailable` with `attempted: true`.
J0 then records `unknown`. No finding becomes unreachable from that answer.
An unsupported language falls back per file to the tree-sitter provider.
A file Joern failed to parse returns `inconclusive` for its findings, with the reason.
A timeout or out-of-memory kill returns `unavailable` with `attempted: true`.
The census must name every file Joern did not cover, under the existing coverage groups.
A partial CPG must never produce an `analysed`, `reachable: false` answer for uncovered files.

### Option (b): offline import into the existing index — rank 2

Shape. An operator runs Joern once, outside the scan. Joern exports facts from the CPG.
An importer in TypeScript maps those facts into the existing SQLite index.
The cleanest target is `ParsedFile` records, one per file, for the imported language.
`buildIndex` already dispatches per language to a `parseXFile` function.
A Joern extractor function could occupy that slot through a build option.
Resolver, `GraphStore`, `Tracer`, and classifier then run unchanged.

The harder target is the derived tables directly. `GraphStore.writeDerived` writes a resolved `Graph`.
Writing derived rows from Joern facts bypasses the resolver and its guards.
Entry points and sinks would then need a second derivation path.
This spike recommends the `ParsedFile` target if option (b) is ever built.

Lifecycle. No JVM runs at scan time. The install story stays Node-only for scans.
The operator workflow gains a step: export, import, then scan. That step needs a CLI flag and docs.
Staleness needs a guard. The index must record the tree manifest the import describes.
A trace against a changed tree must refuse or re-derive, through the version constants.

Failure modes. A stale import is the main hazard. It can answer for code that no longer exists.
Missing fields are the second hazard. `ParsedFile` carries kwargs, function arguments, and dynamic flags.
A Joern dependence edge does not map one-to-one onto those fields `[verify]`.
Synthesised symbol refs from dependence edges will approximate the member-path taint model.
Any file the export omitted must enter the census as unanalysed, never as absent.
Version bumps (`PARSER_VERSION`, `RECORD_VERSION`) must invalidate pre-import rows.

### Option (c): replace the index entirely — rank 3, argued against

Shape. Remove the tree-sitter store. Read Joern CPGs directly in a new provider.
Optionally delete `src/graph/store.ts`, `indexer.ts`, and the extractors.

The evidence argues against replacement. Coverage would narrow to frontends with mature support `[verify]`.
The Kotlin, Scala, C#, and Swift rows above are unknowns today.
Warm incremental reuse would be lost, unless Joern gains equivalent caching `[verify]`.
Framework entry models would need reimplementation as CPGQL queries.
The sink and source tables would need re-derivation per language.
The unresolved-call guard in `Tracer` would need an equivalent absence rule on the CPG.
The coverage census vocabulary in the contract would need a new producer.

Distribution cost also argues against replacement. Arniko installs with Node and pnpm today.
A replacement makes a JVM and a large binary a hard dependency of every scan.
The supported platform is Linux-first, with an 8 GB-class development host in view.
Scanner binaries are separate by design in this product. Graph analysis should stay that way.

Replacement becomes rational only under specific evidence. The trial in section 4 would need to show Joern dominance.
Dominance means most modelled languages, not one frontend. Prior knowledge does not support that expectation `[verify]`.
A per-language replacement behind the provider is option (a), not option (c).

### Shared failure table

| Failure | Required behaviour | Contract result |
|---|---|---|
| Joern binary missing, auto mode | Use tree-sitter provider; report backend reason | Unchanged current answers |
| Joern binary missing, explicit request | Refuse with reason; scan continues | `unavailable`, `attempted: true` → `unknown` |
| Language unsupported by Joern | Fall back per file to tree-sitter | Unchanged answers for those files |
| File parse failure in Joern | Name the file in the census | `inconclusive` → `unknown` |
| Timeout or JVM kill | Kill process tree; record reason | `unavailable`, `attempted: true` → `unknown` |
| Partial or stale CPG | Refuse absence claims for uncovered files | `inconclusive` or `unavailable`, never `analysed` false |
| Version mismatch | Change provider version and analysis id | Re-derivable judgements only |

## 4. Trial design: one language, C

### Why C

C is the one language with a quantified, Joern-shaped failure in this repo.
`docs/graph-c-baseline.md` shows parse coverage as the weak part, at 93 to 99 percent binding once parsed.
The failures come from macros and preprocessing, which tree-sitter does not perform.
A real C frontend attacks exactly that failure class `[verify]`.
The corpus also carries labelled C cases with safe twins. See the subset table below.

Python was rejected for the first trial. Its measured binding rate is the lowest of the two measured trees.
Its misses come from plugin dispatch and runtime selection. A CPG frontend shares much of that limit `[verify]`.
Java was rejected for the first trial. The corpus holds no `.java` cases today.
The OWASP Java suite exists under `benchmark/suites/owasp-java.json`, as a whole-tree external suite.
That suite is a plausible second trial. It is larger and less directly comparable to the census numbers.

### Corpus subset

The benchmark layout is fixed by `benchmark/README.md`.
Each case sits at `benchmark/corpus/<category>/<case-id>/` with a `case.json` label.
A vulnerable tree and a safe twin sit beside the label, named `vulnerable/` and `safe/`.
The corpus holds 85 cases in total. The `reachable` label is true for 61 cases and false for 24.
The C subset holds seven cases. Every C case carries `reachable: true`.

| Case id | Category | Labelled CWE in `case.json` |
|---|---|---|
| `c-path-copy` | buffer-overflow | See `benchmark/corpus/buffer-overflow/c-path-copy/case.json` |
| `c-report-shell` | command-injection | CWE-78 |
| `c-frame-apply` | deserialization | See the case directory under `benchmark/corpus/deserialization/` |
| `c-log-open` | path-traversal | See the case directory under `benchmark/corpus/path-traversal/` |
| `c-helper-query` | sql-injection | See the case directory under `benchmark/corpus/sql-injection/` |
| `c-tenant-query` | sql-injection | See the case directory under `benchmark/corpus/sql-injection/` |
| `c-sha1-digest` | weak-crypto | See the case directory under `benchmark/corpus/weak-crypto/` |

One limitation must be stated before any run. The C subset has no `reachable: false` case.
Precision therefore comes from the seven safe twins, not from unreachable labels.
A safe twin must not produce an exploitable graph state in either arm.
The trial harness should also add dead-function probes from `tests/graph/c.test.ts` fixtures.
Those probes already assert unreachable handling for current C code.

### Real trees

The real-tree arm reuses the three pinned trees from `docs/graph-c-baseline.md`.
The trees are git, zlib, and jq, at the commits recorded in that document.
The current-arm numbers already exist there. The trial must not re-derive them differently.
`scripts/graph-census.mjs` produced the current-arm census. The trial reuses that script unchanged.
The Joern arm runs the pinned frontend on the same three checkouts.
Both arms index identical trees, outside the corpus checkouts.

### Harness and arms

The current arm runs `arniko graph build` plus `scripts/graph-census.mjs` on each tree.
It also runs `arniko graph trace` at each corpus case's labelled lines.
The Joern arm runs the pinned Joern C frontend on the same trees `[verify]`.
A trial-only script, kept outside `src/`, exports methods, calls, and flow facts.
The script maps Joern sink calls through the CWE table in `src/graph/sinks.ts`.
Sink kinds come from `CWE_TO_SINK_KINDS` and `SINK_CWE` there. No new sink table is invented.
The trial records the Joern version, JDK version, and frontend name for every run.

### Metrics

The trial compares the two arms on pre-registered metrics. Labels predate any run.

| Metric | Definition | Source of labels |
|---|---|---|
| Corpus recall | Vulnerable trees reaching exploitable or reachable graph state at labelled lines, within two lines | `case.json` `vulnerable.lines` and `reachable` |
| Corpus precision | Safe twins producing an exploitable graph state; target is zero | `safe/` twins in each case |
| Parse coverage | Modelled files parsed whole, as a share of modelled files | Census `seen`, `modelled`, `parsed`, `parse failures` |
| Internal call resolution | Resolved repo-internal calls over repo-internal calls | `GraphStats` current arm; Joern call edges to defined methods `[verify]` |
| Cold build time | Wall time for a full index of each tree, single run | Trial timing on the trial machine |
| Warm build time | Wall time for a second run with no tree changes | Trial timing on the trial machine |
| Peak memory | Peak RSS during the cold build of the largest tree | Trial measurement; host budget is 8 GB |
| Index size | `graph.db` size versus CPG and exported-facts size | Trial measurement |
| Sink classification | State distribution over every sink the census finds | `scripts/graph-census.mjs` current arm; Joern facts arm |

### Kill criteria

Each criterion is a stop rule, registered before the trial runs.

K1, correctness. Kill on any safe twin reaching exploitable in the Joern arm. Kill also if corpus recall falls below the current arm on any case.

K2, coverage premise. Kill if Joern parse coverage does not improve by at least 30 percentage points, aggregated over the three real trees. The premise of the C trial is preprocessing. No premise gain means no case.

K3, absence safety. Kill the provider shape if facts cannot guarantee absence safety. A sink in a file Joern failed to parse must never read as absence. The bindings variant may survive K3. The provider variant may not.

K4, cost. Kill default-on ambitions if the jq cold build exceeds ten times the current census build time. Kill also on peak RSS above 3.5 GB, or on an index above twenty times the `graph.db` size.

K5, build-system dependence. Kill the C trial if the frontend needs compile commands that the three trees cannot supply. Reassess Java as the trial language in that event `[verify]`.

K6, licence and provenance. Kill bundling if the pinned Joern release, or its bundled dependencies, is not Apache-2.0-clean for distribution `[verify]`. An external opt-in binary may still be acceptable.

Pass bar. Proceed to option (a) only if K1 to K6 all pass or degrade to opt-in as noted. Corpus recall must at least match the current arm. Real-tree parse coverage must clear the K2 bar.

## 5. Effort estimates

Scale used here: S means up to one week. M means two to five weeks. L means six weeks or more.
Estimates assume one developer. Ranges include tests and docs. They exclude the trial itself.

Option (a), sidecar provider: **M, about three to five weeks.**
The provider skeleton copies the lazy-load shape of `GraphReachabilityProvider`.
Process lifecycle work follows the scanner adapter precedent: detection, timeout, and kill.
The CPGQL export script is new Scala code in this repo. That is the main expertise risk `[verify]`.
Fact mapping needs an adapter, an analysis-id digest, and `PathHop` translation.
Hybrid fallback wiring sits in `openScanGraph`. Tests need a fake Joern fixture, like `tests/graph/stand-in-opengrep.ts`.

Variant (a2), bindings only: **S to M, about one to three weeks.**
The bindings map, the CLI flag, and the inferred-hop marking already exist.
Work remains in the Joern export, the importer, and target validation against `FuncRec` ids.
Value is narrower. Variant (a2) arrives after the trial only if K3 kills the provider shape.

Option (b), offline import: **M to L, about four to eight weeks.**
Runtime lifecycle work disappears. Mapping fidelity work replaces it.
`ParsedFile` synthesis must cover functions, calls, kwargs, and dynamic flags.
Stale-import refusal needs manifest recording in the store `meta` table.
Version constant bumps and their rebuild tests are mandatory here, per `src/graph/README.md` rule 3.
Operator workflow needs a flag, help text, and documentation.

Option (c), full replacement: **L, one quarter or more.**
The work includes fourteen language frontends or accepted coverage loss `[verify]`.
Entry, sink, and source models must be rebuilt or re-expressed as queries.
The absence guard, the census, and the bindings seam must be reimplemented.
Every test under `tests/graph/` would need porting or writing new.
Existing user indexes would need migration through the version constants.
Regression risk dominates the estimate. The estimate stays L even under optimistic assumptions.

## 6. Recommendation and next step

Run the C trial in section 4. Change no `src/` code for the trial itself.
Keep the trial harness outside `src/`, beside the census tooling style.
Record Joern and JDK versions, and verify every `[verify]` item at the pinned release.
Check the licence file before any bundling discussion `[verify]`.

If the trial passes, build option (a) for C only. Default stays tree-sitter.
Joern stays an opt-in external binary, like the scanner binaries on `PATH`.
The provider composition lives in `openScanGraph`. Fallback per file is mandatory.
If K3 fails, fall back to variant (a2). If K2 fails, stop. The premise failed.

Do not pursue option (c) on current evidence. Revisit only after per-language results exist.

## Appendix: evidence index

| Claim in this report | Evidence |
|---|---|
| Provider seam and result union | `src/judge/types.ts`, `ReachabilityProvider` and `ReachabilityResult` |
| Current provider and mapping | `src/graph/provider.ts`, `GraphReachabilityProvider`, `reachabilityFromTrace` |
| Scan-time wiring | `src/graph/scan.ts`, `openScanGraph`; call sites in `src/cli.ts`, `src/ci/scan.ts`, `src/benchmark/scan.ts`, `src/mcp/tools.ts`, `src/server.ts`, `src/review/cli.ts` |
| Index location precedence | `src/graph/index-location.ts`, `indexLocation` |
| SQLite schema and store | `src/graph/store.ts`, `SCHEMA`, `GraphStore`, `loadGraph` |
| Build orchestration and versions | `src/graph/indexer.ts`, `buildIndex`, `PARSER_VERSION`, `RESOLVER_VERSION`, `RECORD_VERSION` |
| Resolver and forced bindings | `src/graph/build.ts`, `Resolver`, `ResolverOptions.bindings` |
| Tracer absence guard | `src/graph/trace.ts`, class header rules and `Tracer` |
| Sink and CWE tables | `src/graph/sinks.ts`, `SINK_CWE`, `CWE_TO_SINK_KINDS` |
| Language set and file selection | `src/graph/types.ts` (`Lang`), `src/graph/languages.ts` (`langOf`) |
| Contract conversion | `src/judge/protocol.ts` (`JudgementProtocol.probe`), `src/judge/j0.ts` (`j0Verdict`) |
| Binder seam | `src/judge/binder.ts`, `Binder`, `bindingsFile` |
| Corpus layout and labels | `benchmark/README.md`; 85 `case.json` files under `benchmark/corpus/` |
| C parse-coverage baseline | `docs/graph-c-baseline.md`, files table and tree commits |
| Warm and cold build timings | `src/graph/README.md`, Measurements section |
| Resolution rates | `src/graph/README.md`, Resolution quality table |

## Open `[verify]` checklist before pinning a version

The checklist below gates any implementation. Nothing here was run in this spike.

- Joern licence text and bundled dependency licences at the pinned tag.
- Frontend names, maturity, and file-extension coverage for each language row.
- C frontend preprocessing behaviour, and any compile-commands requirement.
- CPGQL and dataflow API names at the pinned version.
- Server mode, CLI scripting mode, and export formats available at that version.
- JVM and JDK version requirements, download size, and typical resident memory.
- Incremental CPG rebuild behaviour, if any, for a changed tree.
- Windows support status, given the Linux-first support statement in `README.md`.
