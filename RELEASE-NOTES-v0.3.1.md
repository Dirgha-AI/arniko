# Arniko v0.3.1 — release notes

Arniko 0.3.1 is a patch release of the 0.3 line. It adds dependency CVE scanning to the default install, closes the SAST coverage gap with eleven precision-first rules, and tightens the secrets pack.
It is a triage aid, not a gate: it cuts review noise and states what it did and did not examine.
No finding is a compliance verdict, and no benchmark figure is a pass/fail gate.

## Install

Requires Node.js 22.13 or newer.

```bash
npm install -g @dirgha/arniko
arniko scan .
```

From source:

```bash
git clone https://github.com/Dirgha-AI/arniko.git
cd arniko
pnpm install --frozen-lockfile
pnpm build
pnpm link --global
```

## What is in 0.3.1

- **Dependency CVE scanning in the default install.** The `dependencies` scanner is now in the default tool set for `arniko scan`, `arniko ci`, the API and the MCP server, and reads seven ecosystems: npm, PyPI, Go, crates.io, Maven, RubyGems and Packagist. A Brotli-compressed snapshot of the seven OSV feeds ships in the package and is resolved after `--db`, `ARNIKO_ADVISORY_DB` and `~/.arniko/advisories.sqlite`. Development-only findings are excluded by default as `not_applicable` with the `dev-dependency` exclusion; `--include-dev` judges them.
- **Coverage-gap SAST rules.** `arniko-core-python` 1.5.0, `arniko-core-javascript` 1.4.0, `arniko-core-yaml` 1.0.0 and `arniko-core-html` 1.0.0 add eleven precision-first rules across nine classes, including SQLAlchemy raw SQL, dynamic `urllib`, logger credential leaks, non-literal imports, insecure WebSockets, regex injection, unsafe format strings, GitHub Actions pinning and missing SRI.
- **Secrets pack 2.4.0.** `arniko-secrets` adds context filters, four new rules (generic API key, AWS Bedrock API key, age secret key, Sourcegraph access token) and a pack-wide test, fixture and documentation path allowlist.
- **One Node baseline.** The package, the Debian and RPM manifests, the install docs and the site all require Node 22.13 or newer. The CI matrix runs Node 22 and 24.
- **Policy-suppressed findings stay visible.** A finding a policy rule suppresses is emitted as `not_applicable` with the rule id as its `stateSupport.ref`, and the `policy` block records the rule applications and their totals. The contract prose, schema descriptions and ADR-0012 now say so.
- **Publish path.** The npm publish job uses npm trusted publishing (OIDC) with no token placeholder, and the GitHub Release notes come from the tag's `RELEASE-NOTES-<tag>.md`.
- **CI diagnostics.** The native job uploads `/tmp/vitest-report.json` on every outcome, so a failing assertion is preserved.

## What the numbers say

The published figures are indexed in [`docs/benchmarks.md`](docs/benchmarks.md). Each carries its corpus, rule configuration, command, date and engine version; a figure without them is not published.

## Release status

`@dirgha/arniko@0.3.1` is published on npm: https://www.npmjs.com/package/@dirgha/arniko/v/0.3.1
The release tarball is `dirgha-arniko-0.3.1.tgz` (21,351,386 bytes, 1,418 files), sha256 `6e432398fddf32350130aefcf42494fedd7f24effab1adc06e05f0aead5a1053` — the digest in `SHA256SUMS` and the tarball the npm registry serves (npm integrity `sha512-jN+FF2rSDQsV9lBvSS30BePSQt+dnVfNjdZBVGabYl7kyKJ2U4QCh883ZiuVXhQ1rxPDhr4emCXbJdh01MAESw==`).
The tag `v0.3.1` points at commit `fb368b1ff7eebb46d420dd33160dbca9fbd962bc`; the publish workflow ran the gate on the tag, built the tarball, SBOM and checksums, and published to npm with provenance.

## Known limitations

- **Triage aid, not a gate.** Arniko cuts review noise; it does not replace review, and no finding is a compliance verdict or a certification.
- **Compliance mapping is evidence, not certification.** A `met` clause means this run produced the evidence and found no open finding. It is not an audit opinion or a declaration of conformity.
- **Scanner binaries are separate.** Arniko detects the scanners on `PATH` and reports each absent one as skipped.
- **Native VEX addon.** The package builds the addon when a Rust toolchain is present. Without one, the VEX API reports the engine as unbuilt.
- **Benchmark figures.** `docs/benchmarks.md` is the index of published figures. A figure without its corpus, rule configuration, command, date and engine version is not published.
