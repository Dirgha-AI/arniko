# Handoff — Arniko pilot, 2026-11-27

Written at the end of the release-closure pass. Read `LAUNCH.md` for the launch
posture and `AUDIT-2026-11-26.md` for the audit. Lokahi is a separate product
and out of scope.

## Goal

One line: ship the pilot from a green gate, with every open decision recorded
and nothing claimed that the repository cannot show.

## State

- Two remotes, both on `main`: `forge` = Forgejo `arniko/arniko-v5`,
  `origin` = GitHub `salikshah/arniko-qoder`. Both carry annotated tag
  `v0.3.0-pilot.1`, which points at the commit that contains this file.
- Forgejo CI run #13 on `9aca44bd` (this file's commit) finished `success` at
  14:03 UTC; run #12 on `3f0ca66` was green before it.
- Working tree clean.

## Done, with the check that shows it

- **The Python parity plan no longer depends on a licence we do not hold.**
  `benchmark/suites/owasp-python.json:59` marks the upstream `semgrep-rules`
  row `shipped: false`, and line 63 clones it over the network. ADR-0027 records
  the decision: the default stays first-party, and the gap is closed with rules
  we write. Verified: `tests/docs/agent-system.test.ts` (218 passed) validates
  every decision record against the index.
- **The roadmap says what can actually be done.** Gap 1 and Phase 1 item 1 in
  `docs/competitive-analysis.md` now plan rule authoring against the
  default-install OWASP Python 0.1 figure, with 61% as the acceptance point.
  That figure is 56.6% TPR / 12.2% FPR, CWE-matched, a record run and not in
  the citable set. Verified: the docs style checker reports 0 errors and 0
  warnings on that page.
- **The per-class weakness is published, not discovered.** `docs/rules.md`
  states the shipped figures by class, including SQL injection at 0 of 5, beside
  the opt-in row's 61.1% CWE-matched at 18.5% false positives.
- **Full gate.** `pnpm gate` on the handoff commit: lint, docs lint, typecheck
  (×2), build and the whole vitest suite. See the result line at the bottom of
  `CHANGELOG.md`, `[Unreleased]`.
- **Environment failures classified.** The docker-cgroup and permission
  failures are host properties, documented in `AUDIT-2026-11-26.md`. The verifier
  reports a host that cannot run the sandbox instead of blaming the finding
  (`80de659`).
- **Full audit on the pilot tag tree, 2026-11-27.** Production dependencies have
  no known advisories (`pnpm audit --prod`); all 17 are dev-toolchain only —
  vitest, vite, tinypool, esbuild, glob and minimatch families. A
  secret-pattern scan over the tree matches only the intentional fixtures in
  `benchmark/corpus/secrets/` and `benchmark/rules/fixtures/`. `pnpm lint:docs`
  reports 94 files, 0 errors, 2 pre-existing warnings. Both remotes carry `main`
  at `9aca44bd` and tag object `fac28f8`.

## Open

1. **Tag numbering.** `package.json` and the binary report `0.3.0`, and
   `CHANGELOG.md` dates `[0.3.0]` to 2026-11-24. Since then the tree has carried
   more than a hundred entries under `[Unreleased]`. A plain `v0.3.0` tag on this
   tree would promise content the changelog says landed earlier, so the pilot is
   tagged `v0.3.0-pilot.1` and the release number stays with the release
   manager.
2. **GitHub Actions are billing-blocked.** Every GitHub-hosted job dies in two
   seconds with no steps. Forgejo is the CI of record.
3. **Proof path needs cgroup v2 domain mode.** `scan --prove` and `verify`
   stop at `inconclusive` on this host. No demo host with working limits exists.
4. **Python recall.** The published figures for the shipped default were
   withdrawn on 22 December 2026. The OWASP Python 0.1 default-install line was
   re-run on 24 December 2026 and is a row in
   [docs/benchmarks.md](docs/benchmarks.md); the other Python configurations
   remain the 24 November 2026 record runs. It is still a rule-writing task, not
   a config flip.
5. **Dev-toolchain advisories.** 17 (3 critical, 1 high, 13 moderate) in
   vitest/vite/esbuild-era dev dependencies. Production is clean; the fix is a
   routine bump (vitest >=4.1.11, vite >=6.4.4).

## Next, ordered

1. Write the missing Python rules, SQL injection first, then command injection
   and path traversal. Each needs a rule, a planted defect and a corrected
   fixture in `tests/fixtures/rules/py/`, then a suite re-run. Acceptance is set
   by that re-run, against the pinned upstream pack's CWE-matched row that
   [docs/benchmarks.md](docs/benchmarks.md) publishes.
2. Provision a demo host with cgroup v2 domain mode, so the proof path runs live.
3. Keycloak OIDC pilot integration in `src/auth/`, with a decision record.
4. MCP HTTP transport on the official `@modelcontextprotocol/sdk`.
5. Dependency-Track export for SBOM and VEX.
6. Promote `[Unreleased]` to a version, cut the matching tag, and re-measure both
   OWASP suites on it.
7. Bump the dev toolchain past the audited advisories (vitest 4.x, vite 6.4.4+)
   and re-run `pnpm gate`.

## Decisions and why

- **Upstream rule sets stay opt-in.** Commons Clause withholds the right to sell
  a product whose value derives substantially from the licensed material, and
  the clone ends the offline install. See ADR-0027.
- **The shipped default is three first-party packs**, dual-licensed, offline,
  and every score on the site comes from a recorded run.
- **Forgejo carries the gate, GitHub is a mirror.** A release gate on a metered
  third party that cannot run is not a gate.
- **Environment-classified failures are skips with a printed reason**, never
  code changes that hide a host property.

## Needs you

- Enable GitHub Actions billing if GitHub-hosted CI is wanted; otherwise the
  forge stays the only gate.
- A demo host with working cgroup v2 domain mode for proof-path demos.
- A decision on Lua or shell, and on VEX via Dependency-Track, when Phase 2
  starts.

## Commands

```bash
pnpm gate                                       # lint, docs, typecheck, build, vitest
pnpm gate:rust                                  # cargo test --workspace
node dist/cli.js --version                       # 0.3.0
git push origin main --follow-tags && git push forge main --follow-tags
node scripts/check-docs-style.mjs docs/         # writing rule
```

## Rollback

All work sits on `main` of two private remotes. Revert the offending commit on a
branch; no history rewrites. Nothing is published publicly, so there is no
external surface to recall.
