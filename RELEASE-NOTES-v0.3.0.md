# Arniko v0.3.0 — release notes

Arniko 0.3.0 is the first release prepared for npm publication as `@dirgha/arniko` (command `arniko`).
It aligns every version statement to 0.3.0 and adds the cited EU CRA and IEC 62443 mapping table.

## Install

Requires Node.js 22.13 or newer.

```bash
npm install -g @dirgha/arniko
arniko scan .
```

Inside Dirgha:

```bash
npm install -g @dirgha/code
dirgha scan .
```

From source:

```bash
git clone https://github.com/Dirgha-AI/arniko.git
cd arniko
pnpm install --frozen-lockfile
pnpm build
pnpm link --global
```

## What is in 0.3.0

- **Version alignment.** `package.json`, `Cargo.toml`, `Cargo.lock`, `action.yml`, the VS Code extension, the operator manifest, the Homebrew formula, the site manifest and the health and SARIF version fields all read 0.3.0.
- **Cited compliance mapping.** `docs/regulatory-mapping.md` lists the EU CRA (Regulation (EU) 2024/2847) and IEC 62443 clauses with their sources. `arniko annex` and `arniko compliance` read the same clause identifiers from code.
- **Conformance annex.** `arniko annex` maps a scan, SBOM and container digest to IEC 62443-4-2, the EU Machinery Regulation and the Cyber Resilience Act. Each clause is `met`, `not_met`, `not_applicable` or `not_evidenced`.
- **Coverage-honest scanning.** Missing or failed scanners are reported as not run, never as a clean result. The real-repository precision study and the OWASP re-runs are indexed in [`docs/benchmarks.md`](docs/benchmarks.md).
- **Publish gate.** `prepublishOnly` runs the gate, and `.github/workflows/publish.yml` publishes a `v*` tag with npm OIDC provenance.

## Release status

The npm publish is gated on the release checks, the independent verifier sign-off recorded in `src/modules/arniko/artifact.ts` (in the Dirgha repository) and the maintainer's approval.
Until the tag is published, install from source.

## Known limitations

- **Compliance mapping is evidence, not certification.** A `met` clause means this run produced the evidence and found no open finding. It is not an audit opinion or a declaration of conformity.
- **Scanner binaries are separate.** Arniko detects the scanners on `PATH` and reports each absent one as skipped.
- **Native VEX addon.** The package builds the addon when a Rust toolchain is present. Without one, the VEX API reports the engine as unbuilt.
- **Benchmark figures.** `docs/benchmarks.md` is the index of published figures. A figure without its corpus, rule configuration, command, date and engine version is not published.
