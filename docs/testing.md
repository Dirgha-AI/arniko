# Testing

What "tested" means in this repository, which modules meet it, and where the gaps
are. The module contracts under `src/<module>/AGENTS.md` each name their own test
command; this document is the policy they refer to and the audit that says which
of them currently hold.

## The policy

A module counts as **tested** when all five of these hold. Anything less is
described by what it does have, not as tested.

1. **A test that exercises the module's own invariants**, including the ones
   its happy path never touches. The invariants are the ones written in the
   module's `AGENTS.md`; each one is named by a test that fails when it is
   broken.
2. **Each behaviour change has a test that fails on the pre-fix code.** A test
   that passes on the old code is not evidence. This has been the most common
   defect in this project: a regression test that never reached the branch it
   named. So the review asks "would this fail if I reverted the fix?". A passing
   suite does not answer it.
3. **Every claim of a refusal is tested**: what the module does when its input is
   missing, empty, unparseable or unauthorised. For anything that runs an
   external tool, that includes the tool's output and the shapes of its failure.
4. **A coverage floor pinned from the runner's number**, for every module on the
   product path. The floor is taken from the CI-measured figure with headroom for
   platform variance, and raised only from a runner's number. A floor pinned to a
   locally measured decimal fails on a machine with a different Node build. The
   reason is in the comment in `vitest.config.ts`, and it is not negotiable.
5. **A derivation test** for any module that caches or generates a value in the
   derivation register (`docs/ownership.md`). The version constant is part of the
   artefact. A stale artefact is detected, and regenerating produces the same
   bytes from the same input.

### Rule packs: the fixture triple, and the removal that proves it

A rule is a claim. Every rule in a pack this repository ships carries three
fixtures under `benchmark/rules/fixtures/<pack>/<class>/`. The first is a
`vulnerable/` file it must fire on. The second is a `safe/` twin of the same code
with the weakness removed.

The third is a `negative/` that looks wrong and is not.
`tests/benchmark/shipped-packs.test.ts` runs every rule against all three.

Two assertions make that suite worth something, and both were learned from
defects that shipped:

- **The fixture test must fail when a fixture is deleted.** Delete
  `benchmark/rules/fixtures/arniko-core-java/xss/negative/` and run the suite: it
  fails and names the path. A fixture suite nobody has seen fail is a suite that
  reads its own directory list and agrees with itself.
- **A rule that pairs two values needs an assertion about the pair.** A fixture
  that only asks "did my rule fire" cannot see a false negative inside a pair.
  Three of the seven defects an independent review found in the credential pack
  were pairing bugs, and every per-rule fixture passed straight through them. The
  test states the pair: two adjacent key pairs each report their own secret. A
  greedy matcher then fails it.

For a credential rule, also assert the captured value: that it is text really
present in the fixture, so a rule that synthesised or truncated its capture
fails. The SAST half cannot assert the capture, because opengrep reports the
matched range and not the value a rule meant to extract. `shipped-packs.test.ts`
says so in its header rather than implying otherwise.

### A number that moves down

A published figure names its corpus, pack, command, date and engine
(`docs/benchmarks.md`). When a change makes a figure fall, report both figures
with the reason. One case is a rule relabelled to the CWE it actually detects, so
a class it never covered stops scoring. A score that only moves up is a score
nobody should trust.

Tests that need something the machine does not have are skipped **by a condition
that names the requirement** (`skipIf(!hasBinary('opengrep'))`, `skipIf(!DOCKER)`),
never silently. When a skip means a gate could not run, the pull request says so.

### Built-in scanner matrix and offline benchmark

Two generated artifacts keep the first-party offline scanners honest:

- `docs/rule-matrix.md` and `benchmark/rule-matrix.json` are produced by
  `scripts/scanner-matrix.ts` from the shipped packs and registries.
  `tests/scanners/rule-matrix.test.ts` runs the script in check mode and also
  compares the committed artifacts with `buildRuleMatrix()`, so a rule or check
  added without regenerating the matrix fails.
- `docs/offline-benchmark.md` and `benchmark/offline-results.json` are produced
  by `scripts/offline-benchmark.ts` from the pinned synthetic corpus under
  `benchmark/offline-corpus/`. `tests/scanners/offline-benchmark.test.ts` checks
  the corpus pin. It runs the harness with `fetch` stubbed to throw and dead
  proxies, then compares the per-class counts with the committed result. SAST is
  reported `not_run` rather than clean when opengrep is absent. The suite also
  asserts a second run is byte-identical. `tests/scanners/builtin-determinism.test.ts`
  checks the in-process secrets and IaC scanners directly for stable ids,
  ordering and fingerprints.

```bash
node --import tsx scripts/scanner-matrix.ts --check
node --import tsx scripts/offline-benchmark.ts \
  --json benchmark/offline-results.json --report docs/offline-benchmark.md
pnpm vitest run tests/scanners/rule-matrix.test.ts \
  tests/scanners/offline-benchmark.test.ts tests/scanners/builtin-determinism.test.ts
```

The benchmark's labels are this project's own, not an independent suite, and
the page says so beside every table. When a scanner is not installed the SAST
class is reported as not run with its reason; it is never counted as clean.

## How to run

```bash
pnpm gate                                  # lint, typecheck, typecheck tests, build, full suite
pnpm vitest run tests/scanners             # one module
pnpm vitest run tests/graph/reachability.test.ts
pnpm test:coverage                         # coverage against the configured floors
pnpm gate:rust                             # cargo test --workspace, when a crate changed
```

Some suites need more than the repository. On this machine the gate ran **72
files and 1,123 tests, with 41 tests in 7 files skipped**, each for a named
reason:

| Skipped file | Tests | Needs |
|---|---|---|
| `tests/e2e/scanners-real.test.ts` | 7 | scanner binaries on `PATH` |
| `tests/e2e/toolchain.test.ts` | 9 | the testbed image (Docker with every scanner) |
| `tests/cost/calibration.test.ts` | 4 | `opengrep` and `betterleaks`, for the timing |
| `tests/e2e/api.test.ts` | 2 | a server configured by environment (`BASE`, `API_KEY`) |
| `tests/e2e/graph.test.ts` | 2 | `opengrep`, so the real scanner drives the graph |
| `tests/e2e/secrets.test.ts` | 2 | `betterleaks` and `trufflehog` |
| `tests/e2e-scan.test.ts` | 2 | any scanner binary, for the end-to-end scan |

Two suites skip when the build is absent and run when it is there.
`tests/e2e/mcp.test.ts` needs `dist/`, and `tests/vex-native.test.ts` needs the
napi addon. That is why the gate builds before it tests. Totals move with every
commit and are printed by `pnpm test`; the per-module numbers below move only when
coverage does.

The CLI suites spawn the built `dist/cli.js`. That makes them the only thing
between a stale build and a green gate. It also makes them load-sensitive enough
to fail on a busy machine for reasons that are not the code.

### Platform

The suite targets Linux. CI runs it on `ubuntu-24.04`, and a green run is defined
there.

On Windows the suite reports failures that are environmental, not product
defects. They are POSIX shell fixtures, missing scanner binaries, and the JVM
tests, which need a Java runtime. Run the suite in WSL2 or a Linux container on
Windows. A failure or a skip on another platform is not evidence about the code.

## Where the floors are

| Unit | Floor | Pinned from |
|---|---|---|
| `src/scanners/**` | 78% lines | CI on node 22 (78.57%), with headroom |
| `src/orchestrator.ts` | 89% lines | CI (89.51%) |
| `src/contract/**` | 90% lines | Branch measurement 93.99%, with headroom |
| `src/judge/**` | 92% lines | Branch measurement 97.06%, with headroom |
| `src/context/**` | 78% lines | CI pass on node 22 |
| `src/graph/**` | **none** | owed — see D-006 |
| everything else | **none, and not measured** | see D-006 |

Two separate gaps live in that table. The graph has no floor although it is
measured. And `coverage.include` in `vitest.config.ts` lists only those six
units. That means `pnpm test:coverage` reports nothing at all for `src/api`,
`src/auth`, `src/db`, `src/observability`, `src/mcp`, `src/scoring`, `src/verify`
and the rest.

A module can lose every test it has and the coverage command will not notice. The
audit below was measured with a temporary config covering `src/**`; that config is
not in the tree, which is the defect.

## The audit

**The invocation.** `pnpm coverage:audit` (`vitest.audit.config.ts`) runs the
whole suite with `coverage.include` covering every file under `src/` and no
thresholds, and writes `coverage-audit/coverage-summary.json`. The table below is
that run, per directory: it is a census, not a gate, and the numbers are
reproducible with one command.

Measured on 2026-11-24 on this branch, Node 24. "Lines" is the v8 line percentage for the module's own
files. Skips are counted, not hidden: a module whose only test skipped is not
covered in practice.

A **Verdict** below is one of four, and "Tested" is reserved for the modules that
meet all five conditions — which in practice means the ones carrying a coverage
floor. A module with good tests and no floor is not tested by this policy's own
definition, and the table says so rather than flattering it.

| Verdict | Meaning |
|---|---|
| **Tested** | All five conditions: invariants named by tests, refusal paths covered, a floor pinned from a runner, a derivation test where one applies |
| **Covers its invariants** | The tests exercise what the module promises, but condition 4 — a floor — is missing |
| **Covered indirectly** | No test file names the module; it is exercised through another module's suite |
| **Partial / No test** | Some or none of the module is exercised at all |
| **Not applicable** | Type-only; there is no behaviour to test |

| Module | Test files | What they exercise | Lines | Verdict |
|---|---|---|---|---|
| `src/` (root files) | `cli`, `cli-outcome`, `orchestrator` ×4, `e2e-scan`, `contract/cli-streams` | The built binary as a child process: `--all`, absent binaries, JSON/SARIF on stdout and logs on stderr, exit codes; policy rewrite; persistence failure surfaced; the scan result | 55.1 overall — `orchestrator.ts` 91.1, `app.ts` 74.8, `server.ts` 34.0, `cli.ts` 0 (see below) | **Tested** — `orchestrator.ts` floored at 89 |
| `src/scanners/` | 11 files under `tests/scanners` | Every CLI adapter through a stub binary against the false-clean shapes; parsers against captured real output; licence gate; severity normalisation; coverage vocabulary | 81.5 | **Tested** — floored at 78, the strongest suite here |
| `src/secrets/` | `tests/secrets/pack`, `tests/benchmark/shipped-packs` | The pack's own contract (version header, dangling component, unexplained suppression), detection and pairing, the denylist's reason per entry, the probe guarantees (fixed https endpoint, header-only, scrubbed reasons, budget), the false-clean failure when the pack cannot load, and every rule against its vulnerable, safe and negative fixture | 72.0 | **Covers its invariants** — no floor |
| `src/graph/` | `tests/graph/reachability`, `tests/graph/scan-contract`, `tests/e2e/graph`, `tests/scanners/coverage-vocabulary` | The four states in two languages, cross-file flow, callbacks, framework entries, incremental rebuild with a deleted file, `not_analysed` with no entry points, and the mapping to contract states | 80.9 | **Covers its invariants** — no floor |
| `src/rules/` | `tests/rules/` | The pack header and fixture naming, the six states, the engine's three ways of producing no answer, the real-engine pack and its flipped safe twin, the exit-code split between 1 and 2, and the command's completion entry | 93.1 | **Covers its invariants** — no floor |
| `src/iac/` | `tests/iac/pack`, `tests/iac/scan`, `tests/e2e/iac` | The pack's own validity, the 28 operators and the three-valued tree, the HCL reader's newline rule, four parsers, the accounting for an unreadable file and an unresolved value, and the adapter's completed/skipped/failed outcomes | — | **Covers its invariants** — no floor |
| `src/extensions/` | 9 files under `tests/extensions` | Every load refusal (unknown document version, unreadable SDK range, misspelt key, uncompilable pattern, duplicate id, invalid pack), the three ways a check can answer, a harness driven against checks that do not fire, and the finding as the contract records it | 81.6 local | **Covers its invariants** — no floor |
| `src/verify/` | 7 files under `tests/verify` | One test per CWE template, framework detection and its refusals, symbol discovery, the `proven`-requires-execution chokepoint, a real container end to end, `arniko verify` exit codes | 91.7 | **Covers its invariants** — no floor |
| `src/scope/` | `tests/scope/mandate-scope.test.ts` | Mandate parse/verify, fail-closed scope predicate: suffix boundary, CIDR, window, quorum, rate, double-encoded path refusal | not measured here | **Covers its invariants** - no floor |
| `src/oracle/` | `tests/oracle/canary.test.ts`, `tests/oracle/evidence.test.ts`, `tests/oracle/differential.test.ts`, `tests/oracle/timing.test.ts` | Canary oracle, evidence digest and credential redaction, differential and timing verdicts with inconclusive arms | not measured here | **Covers its invariants** - no floor |
| `src/session/` | `tests/session/session.test.ts` | Session matrix shape and validation, tenant isolation across roles, role checks, credential injection and redaction, attributable multi-actor replay with no raw secret in transcripts, BOLA digest signal | not measured here | **Covers its invariants** — no floor |
| `src/engage/` | `tests/engage/lifecycle.test.ts`, `tests/engage/store.test.ts` | Atomic store, resume from checkpoint, partial naming, budgets, exit-code mapping | not measured here | **Covers its invariants** - no floor |
| `src/dast/` | `tests/dast/packs.test.ts` | Pack schema, refusing a pack with no oracle or unknown oracle, requiring vulnerable/twin/absence fixtures | not measured here | **Covers its invariants** - no floor |
| `src/recon/` | `tests/recon/recon.test.ts`, `tests/recon/predict.test.ts` | HTTP surface map (links, forms, budget, depth), OpenAPI/GraphQL discovery, graph-predicted routes, honest unreachable reporting | not measured here | **Covers its invariants** - no floor |
| `src/suite/` | `tests/suite/suite.test.ts` | Module map shape, one name per thing, fail-closed gate runner, probe outcomes, doctor rows and json | not measured here | **Covers its invariants** - no floor |
| `src/review/` | 6 files under `tests/review` | Snapshot immutability, exact quote verification, strict reviewer parsing, state caps, verifier sessions, receipt chain, CLI exit codes and stdout discipline, and the provider transport (timeout, oversized body, no-content, key redaction) | not measured here | **Covers its invariants** — no floor |
| `src/install/` | 4 files under `tests/install` | Config/schema parity, scanner trust, plan/backup/idempotence, conflict retention, uninstall ownership, hook generation and opt-in, override, CLI refusals | not measured here | **Covers its invariants** — no floor |
| `src/version/` | `tests/version/doctor.test.ts` | Package/git/docs/artifact claims, missing claims, tag and dirty-state reporting, read-only behavior, `--check` exit status | not measured here | **Covers its invariants** — no floor |
| `src/safety/` | `tests/safety/input-limits.test.ts` | Explicit input caps, fail-closed rejection, no payload echo, byte/character distinction | not measured here | **Covers its invariants** — no floor |
| `src/contract/` | 7 files under `tests/contract` | Schema ↔ TypeScript agreement, canonical determinism, judge-swap invariance, projector refusals, the policy record, SARIF, stdout discipline | 93.0 | **Tested** — floored at 90 |
| `src/capabilities/` | `tests/honesty/capability-invariant`, `probe-version` | The fail-closed derivation matrix, the verdict that is never clean without positive evidence, and the scanner-version probe rows | not measured here | **Covers its invariants** — no floor |
| `src/triage/` | 5 files under `tests/triage` | CVSS against known vectors, severity precedence, fingerprint stability and permutation invariance, merge/correlate behaviour, pinned metrics and the false-merge estimate with a planted fault | not measured here | **Covers its invariants** — no floor |
| `src/policy/` | 8 files under `tests/policy` | Ignore globs and expiry, snapshot freshness both ways, baseline key vs id, prioritisation, the gate matrix and exit codes, the licence section | not measured here | **Covers its invariants** — no floor |
| `src/supplychain/` | 6 files under `tests/supplychain` | Release signature and each tamper case, SBOM determinism, an unpinned action, version drift, release metadata and the scorecard gate | not measured here | **Covers its invariants** — no floor |
| `src/pool/` | `tests/pool/schema`, `publish`, `query`, `cost`, `cli` | The five invariants and the arithmetic a schema cannot do, publishing and every refusal, every way a bundle can be altered, the projection that never leaks silence, the HTTP face, the measured against the assumed cost, the CLI end to end | 66.4 overall — 0 in `cli.ts`, which runs as a child process (see `src/` above) | **Covers its invariants** — no floor |
| `src/bundle/` | `tests/bundle/archive`, `bundle`, `resources`, `egress-blocked`, `telemetry`, `cli` | The deterministic archive and its unsafe entry types; build roundtrip and every tamper case; install, overwrite and a changed or missing resource; a full scan with sockets, DNS and HTTP patched to throw; the static no-telemetry check; the commands end to end | not measured here | **Covers its invariants** — no floor |
| `src/judge/` | `tests/judge/resolver`, `tests/judge/binder`, plus the contract suites | Each of the four resolution rules, capping, a binder's proposal staying data, provenance recorded | 97.1 | **Tested** — floored at 92 |
| `src/scoring/` | `tests/scoring/risk`, `exposure`, `provider`, `reachabilityWire` | The formula against known cases, provenance and the 0.5 default, the factor bands, capture and replay | 94.9 | **Covers its invariants** — no floor |
| `src/feeds/` | `tests/feeds/parse`, `store`, `catalog`, `refresh`, `cli`, `tests/scoring/exploitFeeds` | The three parsers and every body they refuse, the digest and row count, the freshness window, the four bands and why EPSS cannot lower one, an offline fixture refresh and an injected-fetch one (a body, a 304, a 500), the CLI's exit codes, and the wire into the risk number | 89.7 | **Covers its invariants** — no floor |
| `src/context/` | 7 files under `tests/context` | Kubernetes, compose and Dockerfile parsing, the exposure scale and its unknown default, topology, render, CLI | 85.3 | **Tested** — floored at 78 |
| `src/api/` | `api-identity`, `api-scan-integration`, `api-history`, `api-ui`, `observability`, `e2e/api` (skipped: needs env-configured server) | Creation, read-back, 401, cross-tenant 404, 403 by role, 400 on a bad body, 503 while draining; the `/ui` pages' sign-in, their coverage line, the states and evidence they show, a census they cannot read, and a target that carries markup | 46.0 — `routes.ts` 73.7, `dashboard.ts` 20.4 | **Covers its invariants** through HTTP, and the dashboard routes are barely exercised — no floor |
| `src/coverage/` | `tests/coverage/census`, `tests/orchestrator-analysis-census`, `tests/api-ui` | A measured census, a census that does not add up, a census from another version, a scan with no census, a scan where nothing was analysed outranking a full census, a finding with no state counted apart, and the record a scan writes for a repository and for a container | not measured here | **Covers its invariants** — no floor |
| `src/index.ts` | none of its own — imported by the contract and health suites | The public library surface: `arnikoMiddleware`, `SecurityShield`, the contract and scoring re-exports | 100 (1 line) | **Covered indirectly** — it re-exports and holds no behaviour of its own |
| `src/auth/` | none of its own — driven through `tests/api-*` | Key generation and hashing, the minimum length, production refusal to start without credentials, development-key refusal | 80.1 | **Covered indirectly** — no unit test for the mode matrix |
| `src/db/` | `tests/db-migrations`, plus every PGlite test | Migrations apply, are idempotent, and agree with `schema.sql`; scans and findings persist | 47.3 — `schema.ts` 100, `client.ts` 9.4 | **Partial**: the schema is exercised, the raw client is not, and the startup column check (`scripts/init-database.mjs`) is **untested** |
| `src/observability/` | `tests/observability`, `tests/observability-shutdown` | JSON log shape, redaction by field and by value, request ids, bounded metric cardinality, drain on SIGTERM | 94.1 | **Covers its invariants** — no floor |
| `src/mcp/` | `tests/mcp/server`, `session`, `findings`, `tests/e2e/mcp` | Handshake and version negotiation, unknown method, malformed line, tool projections, a failed scan as a tool error | 39.1 — `tools.ts` 35.1 | **Covers its invariants**, with the tool bodies thin — no floor |
| `src/operator/` | `tests/operator/*` (seven files), `tests/scan-history`, `tests/api-history` | A run that examined nothing never reported `Succeeded`; a spec refused rather than defaulted; a schedule that never fires rejected; every API failure thrown; the CRD vocabulary matched to the code | to be measured in CI | **Covers its invariants** — the loop is asserted on the patch a cluster would receive; no floor |
| `src/lsp/` | `tests/lsp/protocol`, `analysis`, `diagnostics`, `evidence`, `proof`, `server`, `manifests`, `e2e`, `neovim` | Framing; nine ways an analysis document can be unreadable; the state-to-severity table over six states and five severities; the coverage sentence for failed and partial runs; a proof record that cannot be read staying `inconclusive`; a real process over a fixture workspace for a finding, a missing command and a run where nothing completed; the two editor manifests against the commands the server answers; a headless Neovim | not measured yet | **Covers its invariants** — no floor |
| `src/compliance/` | `tests/compliance/sbom`, `control-mappings`, `cli-sarif` | CycloneDX from the real lockfile with real hashes, mapping order, the no-status rule | 96.9 | **Covers its invariants** — no floor |
| `src/cost/` | `tests/cost/estimate`, `cli-cost`, `calibration` | Arithmetic and assumptions, `--diff`, and timing real binaries against the predicted range | 97.1 | **Covers its invariants** — no floor; calibration skips where the binaries are absent |
| `src/benchmark/` | `tests/benchmark/benchmark`, `suite`, `rules`, `proof-report` | The corpus loads and every case carries a label; a fixed scanner output scores to the expected recall and precision; the OWASP suite definitions, their digest and the two conventions; the first-party rule pack against the corpus; the report that carries the misses | not measured here | **Covers its invariants** — no floor; the published numbers come from real runs, not from a fixture |
| `src/knowledge/` | 5 files under `tests/knowledge` plus the bandit cases in `tests/scanners/false-clean-contract.test.ts` | The loader's fail-closed paths (missing, empty, unparseable, invalid record, alias collision, unknown-with-a-value); worktree and remote normalisation; every Rama rule and the confidence cap; the model discard paths; the CLI's exit codes including a failed scan | not measured here | **Covers its invariants** — no floor yet |
| `src/loop/` | `tests/loop/transitions`, `journal`, `kpi`, `tasks`, `report`, `e2e` | Each movement, including the three a lost scanner produces; the pairing rules; an edited, removed or replaced journal entry and a document that is gone; the rates and the not-comparable rule; two fixture commits through the shipped scan path | not measured here | **Covers its invariants** — no floor |
| `src/aggregate/` | `tests/aggregate/sarif`, `history`, `vex`, `dashboard`, `api`, `cli` | Six producers in six SARIF shapes and the export/import roundtrip per producer; append-only history with duplicates refused and bad lines named; diff classes and the not-comparable rule; trend zero points; OpenVEX and CycloneDX suppression by vulnerability and product with the finding kept and counted apart; every dashboard section and the escaping of untrusted text; a real HTTP server's routes and refusals; the CLI end to end | not measured here | **Covers its invariants** — no floor |
| `src/cli/` | `tests/packaging/completion`, `tests/packaging/artifacts` | The command and flag table against the real parser and the real dispatch, in both directions; a flag the parser refuses, to prove that check would notice one; the syntax of each shell script; the committed completion files against what the binary prints | not measured here | **Covers its invariants** — no floor |
| `src/detectors/` | `tests/detectors/ruleEngine`, `tests/orchestrator-policy` | `suppress` and `escalate`, schema refusals, cannot-invent, persistence after a rewrite | 93.5 | **Covers its invariants** — no floor |
| `src/autofix/` | `tests/autofix/autofix` | Each of the five classes against a vulnerable fixture and its corrected twin; every refusal asserted on its reason; an unparseable file producing no patch; an unsupported language and a missing file reading as gaps rather than as clean; a patch that does not re-parse being discarded; two findings in one file becoming one patch and a collision being rejected; the diff applied by `git apply`, including a file with no trailing newline | 83.2 over `src/autofix/**`, counting the type-only `types.ts` at 0 | **Covers its invariants** — no floor, because the figure is local and not from CI |
| `src/exporters/` | none of its own — through `tests/contract`, `tests/mcp/findings` | The agent report as an alias of the contract, SARIF from the contract | 88.9 | **Covered indirectly** — no test names it |
| `src/security/` | `tests/security/sif`, `tests/security/lokahi-gate` | Intent classification and alerting; the WASM gate with and without the artifact, and the recorded checksum | 76.0 | **Covers its invariants** — no floor — but `sif.ts`, `dast-authorization.ts` and `tool-attestation.ts` have **no caller** |
| `src/audit/` | none of its own — through `tests/api-*` | Rows written on create and on denial, read back | 96.0 | **Covered indirectly** — no floor |
| `src/vex/` | `vex-native`, `vex-absence`, `vex-health` | Sign, verify, tamper rejected, the absence error naming the build command, `/health` reporting | 70.5 | **Covers its invariants** — no floor; `vex-native` skips without the addon |
| `src/integrations/` | only `siem.ts`, through `tests/api-*` | The hash chain the audit service writes | 10.0 — `siem.ts` 20.0, the other three 0 | **Partial**: `alerts.ts`, `bucky-mesh.ts`, `githubActions.ts` have no test and no caller |
| `src/middleware/` | `tests/security/lokahi-gate.test.ts` | The WASM gate loaded and absent, the recorded checksum, the JavaScript fallback producing the same verdict | 54.7 | **Covers its invariants** — no floor; the one control here that the MCP shield tool calls |
| `src/monitors/` | **none** | — | 0 | **No test, no caller** |
| `src/services/` | **none** | — | 0 | **No test, no caller** |
| `src/ci/` | **none** | — | 0 | **No test, no caller** |
| `src/dependencies/` | `tests/dependencies/*` (eight files), `tests/contract/unanalysed` | The four ecosystems on real manifests; interval membership across multi-window ranges; every degraded-database state resolving to `unknown`; the shipped scanner→exporter path; CLI exit codes 0/1/2 | to be measured in CI | **Covers its invariants** — no floor yet; the false-clean rule is asserted per state, and seven mutation checks are recorded on the pull request |
| `src/performance/` | **none** | — | 0 | **No test, no caller, and the scan body is a stub** |
| `src/types/` | no file of its own | Type-only; exercised by every consumer | 100 (no runtime statements) | Not applicable — no behaviour to test |

One number in that table is a measurement artifact rather than a finding.
`src/cli.ts` reports 0% because the tests execute the built binary as a child
process, so nothing imports it in the measured process. That is the right way to
test a command surface and the wrong way to read a coverage report;
`tests/cli.test.ts` is the evidence for `cli.ts`, not the percentage.

### What the audit says

**The product path is tested where the product's claim lives.** The six
false-clean shapes, the four reachability states, the proof requirement, the
contract's structural evidence rules and the determinism guarantee each have a
test that fails when they are broken. That is the part a customer's verdict
depends on.

**Four modules carry a claim without a floor**: `src/graph` (80.9% measured,
unfloored), `src/scoring` (94.9), `src/verify` (91.7) and `src/api` (46.0). The
graph is the worst of the four to leave unfloored, because its failure mode is an
absence claim and that is the claim the product sells. The API is the worst
measured, because the tenancy and role checks that pass today can regress without
a number moving.

**Three modules are thin where the numbers look fine.** `src/api/dashboard.ts`
(20.4%), `src/mcp/tools.ts` (35.1%) and `src/db/client.ts` (9.4%) are the three
largest bodies of code on a product path. Nothing there is exercised
meaningfully. Nothing there is known to be broken; the point is that nothing
there is known.

**Eleven files have no test and no caller.** They are `src/monitors/*`,
`src/ci/github-action.ts` and
`src/performance/batch-scanner.ts`. The rest are
`src/integrations/{alerts,bucky-mesh,githubActions}.ts`,
`src/security/{sif,dast-authorization,tool-attestation}.ts`,
`src/db/persistence.ts` and `src/api/dashboard-real.ts`. Two of those (the last two)
cannot even be imported: they name modules that do not exist (D-004).

**Two tests prove a module works without showing the product uses it.**
`tests/security/sif.test.ts` and the unwired integrations are honest unit tests of
code that nothing calls. They are not evidence that the feature exists, and no
release note may read them that way.

**The gaps that matter, in order.** A floor for `src/graph` from a runner's
number. Coverage measurement for the modules the config does not include, so the
number exists at all. A floor for `src/scoring` and `src/verify`.

A test for the database startup column check, since it is the last line of defence
between a migration and a deployment that silently cannot persist a scan. Then
either wiring or deletion of the unwired eleven — a test for code nobody calls is a
test of nobody's product, and the department rule is wire or delete.

## Focused runs in a worktree

Scope a focused run by directory (`node node_modules/vitest/vitest.mjs run tests/oracle`),
not by a single file path. Directory filters were observed to narrow correctly in every
lane worktree. A single-file argument formed from an untracked path was observed to
fall back to the full project (271 files), which is why the command in this section is
the directory form.

The full suite is the gate; a directory run is a convenience.

