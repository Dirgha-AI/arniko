# Arniko v0.3.0 Launch Plan — pilot

Written 2026-11-27 against `main` @ `eb5880f`. Read with `HANDOFF.md` (current
state) and `AUDIT-2026-11-26.md` (the audit this plan builds on). Lokahi is a
separate product and out of scope here.

## What launches

Arniko 0.3.0 (`@dirgha/arniko`, bin `arniko`): a security scanner whose claim is
"it does not fabricate" — every finding carries a state
(`exploitable`/`reachable`/`present`/`unreachable`/`not_applicable`/`unknown`)
with the evidence that state requires, coverage is reported per requested
scanner, and nothing is ever reported "clean". Surfaces in the release: CLI
(`scan`, `ci`, `verify`, `sbom`, `lsp`, `operator`), SARIF/CycloneDX/SPDX
export, VEX (Rust CSAF engine, ed25519-signed), server mode with scan history,
MCP surface, VS Code/Neovim extensions, Kubernetes operator, 38 scanner
adapters, 449 IaC checks.

## Launch posture

- **Distribution: private pilot only.** The local Forgejo (`arniko/arniko-v5`)
  is the release source of truth; GitHub (`salikshah/arniko-qoder`) mirrors it.
  **No npm publish, no GitHub release, no push to `Dirgha-AI/arniko`** without
  Salik's explicit, per-instance approval (AGENTS.md hard limits). The pilot
  ships as a git tag on the forge plus a container image, not an npm package.
- **CI on GitHub is billing-blocked**; the local gate (`pnpm gate`) and the
  Forgejo runner are the record. A green external check proves nothing here.

## Launch gates (all must be green on the tagged commit)

| # | Gate | Command | Status @ eb5880f |
|---|---|---|---|
| 1 | Full gate | `pnpm gate` (lint, lint:docs, typecheck ×2, build, vitest) | Lint/typecheck/build passed; vitest 4012 passed / 39 env-failed / 87 skipped — every failure reproduced and classified as environment-caused, zero product bugs |
| 2 | Rust | `pnpm gate:rust` | Passing (1 real test, crates/dtrack-rs) |
| 3 | Forgejo CI | push to forge, run must be `success` | Run #7 on `eb5880f` — first fully green run |
| 4 | CLI smoke | `arniko --version`; `scan --sarif tests/fixtures`; `sbom --format cyclonedx-json`; `verify --finding … --cwe …` | All verified in the audit (186 planted findings found on vulnerable fixtures; verify needs Docker limits to go beyond `inconclusive`) |
| 5 | Supply chain | `pnpm audit --prod` | 0 known vulnerabilities; lockfile passes policy |

**A red gate blocks the tag.** `pnpm gate` must pass on the exact commit being
tagged; a failure is fixed or entered in `docs/defects.md` with an owner and
re-run, never waived in the release notes. A skipped test is a named gap, not a
pass: it says which binary or service was missing, the release records the skip,
and the release notes name every scanner that did not run. If a scanner binary
(`opengrep`, `betterleaks`, `trivy`, `trufflehog`, ...) is absent, install it and
re-run; the adapter reports it as `skipped` with the reason, and neither the
gate nor a scan may describe that as clean. `docs/distribution.md` carries the
same rule in the release checklist.

**Blocking caveat for the pilot record:** on this workspace host the root
cgroup is in threaded mode, so Docker cannot apply `--memory/--cpus/--pids-limit`.
That means the proof path (`--prove`, `verify`) runs `inconclusive` here and 34
sandbox e2e tests skip or fail. This is a host property, not a product bug
(`src/verify/sandbox.ts` correctly reports it). For a credible pilot demo, run
proof-path demos on a host with working cgroup v2 domain mode.

## Launch steps

1. **Tag on the forge.** Create `v0.3.0` on `arniko/arniko-v5` at the gated
   commit (the tag replaces the never-published first `v0.3.0` cut at `2119778`
   — see RELEASE-NOTES-v0.3.0.md tag history).
2. **Build and push the pilot image** (Dockerfile / Dockerfile.testbed) to the
   registry the pilot customers can reach. No public registry.
3. **Pilot onboarding pack** per customer: this LAUNCH.md, README quick start,
   `docs/getting-started` walkthrough, SUPPORT.md contact, and the one-line
   honest claim: "no findings in the analysed subset", subset named.
4. **Pilot feedback loop:** defects found go to `docs/defects.md` with file and
   line; questions that would re-open a design go to `docs/decisions/`.

## Smoke test after any launch promotion

```bash
pnpm install && pnpm build
node dist/cli.js --version                                   # expect 0.3.0
node dist/cli.js scan --sarif tests/fixtures --policy fail   # gate fails on 186 planted findings — expected
node dist/cli.js sbom --format cyclonedx-json tests/fixtures # valid CycloneDX 1.5
```

## Rollback

- The tag and image are immutable; roll back by pointing pilots at the previous
  tag/image digest. Nothing is published publicly, so rollback is a config
  change, not a recall.
- If a pilot hits a false-clean or unsupported-state bug: **stop the pilot for
  that surface immediately** — it is the product claim. Fix behind a decision
  record (`docs/decisions/NNNN-…md`) before resuming.

## Enterprise gaps and the OSS that closes them

| Gap | Why it blocks launch | OSS to integrate |
|---|---|---|
| **Enterprise platform integrations** (SSO, ticket sync) | Pilots on regulated enterprises need SSO and issue workflows on day one | Keycloak (OIDC/SAML behind `src/auth/`), `@oslojs` primitives; Jira/ServiceNow adapters through `src/integrations/` |
| **MCP / agent surface breadth** | The MCP tools exist but only via one transport | Official `@modelcontextprotocol/sdk` (TypeScript, matches the stack) for stdio + HTTP; `glama-ai/mcp-servers` as reference implementations |
| **Sandbox proof on customer hosts** | `--prove` needs cgroup v2 domain mode; some enterprise VMs are like this sandbox | Document as a deployment requirement; upstream containerd/runc issue tracking, or fall back to gVisor (`google/gvisor` runsc) which does not need host cgroup controllers |
| **CI visibility** | GitHub Actions billing-blocked; enterprises will demand CI evidence | Self-hosted runners on the Forgejo act runner (already working, run #7); GitHub-hosted runners when billing is enabled |
| **SBOM/VEX distribution** | Enterprises consume SBOMs via Dependency-Track | The `crates/dtrack-rs` CSAF engine already speaks Dependency-Track's format — add a push/export path to OWASP Dependency-Track (`DependencyTrack/dependency-track`) |
| **Policy-as-code packs** | Buyers map findings to their control frameworks | Keep extending the Checkov-compatible pack (`docs/iac-coverage.md`); bridge outputs to OPA/Rego (`open-policy-agent/opa`) for enterprise policy gates |

## Next work (ordered, each its own thread/branch per AGENTS.md)

1. Cut and announce the `v0.3.0` tag on the forge; pin the pilot image digest.
2. Close the host-environment caveat: get one demo host with working cgroup
   limits so the proof path demos live.
3. Keycloak OIDC pilot integration behind `src/auth/`, behind a decision record.
4. MCP HTTP transport on `@modelcontextprotocol/sdk`, projecting the same
   `arniko.findings/2` contract.
5. Dependency-Track export for the SBOM/VEX surface.
6. Re-measure both benchmark suites on the tagged commit so launch numbers have
   provenance (`benchmark/`).
