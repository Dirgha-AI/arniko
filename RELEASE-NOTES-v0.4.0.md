# Arniko v0.4.0 — release notes

Arniko 0.4.0 is a minor release. It adds native extractors for nineteen more languages, a triage layer that filters and presents findings without changing their evidence, a wider CLI contract, CI workflow templates, and a hardened operator deployment.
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

## What is in 0.4.0

- **Native language coverage.** The code graph now reads thirty-three bound languages. New native extractors cover Bash, Lua, JSON, XML, YAML, HTML, R, Clojure, Scheme, Lisp, Julia, OCaml, Cairo, Circom, Jsonnet, Solidity, Move on Aptos and Sui, Hack, and Dart, beside the earlier TypeScript, JavaScript, Python, Java, Kotlin, Scala, Go, Ruby, PHP, C, C++, C#, and Rust readers. A language identity and maturity record states the boundary of each binding.
- **Triage as local metadata.** Confidence, category, lifecycle and rule filters, finding-time windows, finding grouping and ordering, taint-suppression admission, inline suppression placement, external comment syntax, the local versus connected evidence guard, and recorded deliberation over imported external findings are exported from the package root. Each filter keeps the original finding, state and evidence intact and names its exclusions.
- **CLI contract.** `--include`, `--exclude`, `.semgrepignore`, `--project-root`, `--exclude-rule`, `--strict`, `--validate`, `--autofix` and `--fix-rules`, `--max-memory`, `--timeout`, `--timeout-threshold`, `--jobs`, `--max-target-bytes`, `--lang`, `--max-log-list-entries`, `--suppress-errors`, the version-check toggle, editor formats, `--junit-xml`, `--gitlab-sast`, and `--files-with-matches` join the command surface. A bare `arniko` prints a welcome screen, and the help list and completions match the dispatch switch.
- **CI comparison and templates.** `arniko ci` resolves named refs and verified fork points as baselines, reports execution-outcome evidence fail-closed, and prints pinned workflow templates for GitHub Actions, GitLab, Jenkins, CircleCI, Bitbucket, Buildkite, Azure Pipelines, Docker, package install and scheduled runs.
- **Operator deployment.** The operator Deployment adds liveness and readiness probes, a CPU limit, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, a projected service-account token, an explicit `node /app/dist/cli.js` command, and a NetworkPolicy; `arniko operator --check` exits after the identity call.
- **Docs and registry truth.** The CLI help, completions, adapter counts, language lists and SBOM claims match the registries; dead files with broken imports and a false-clean batch stub are removed; the scanner registry contract is complete for every registered adapter; the dashboard timeline keys days in UTC.
- **Rule collections.** `arniko.rules/1` collections accept author-assigned severities, per-check path scopes, nested metadata, version gates, multi-language dispatch, and rules bind to the native parsers.
- **Reports and evidence.** The `dirgha.evidence/v1` envelope, the framework projections and the Executive 360 dossier, finding fix suggestions, the robotics ROS 2 gate with CycloneDX, OpenVEX and CSAF emissions, and the aggregation history round out the release.

## What the numbers say

The published figures are indexed in [`docs/benchmarks.md`](docs/benchmarks.md). Each carries its corpus, rule configuration, command, date and engine version; a figure without them is not published.

## Release status

`@dirgha/arniko@0.4.0` is prepared for publication. The tag is not created yet, and the npm publish waits for the maintainer's sign-off.
The prepared package is `dirgha-arniko-0.4.0.tgz` (21,132,635 bytes, 1,594 files), sha256 `a65b85608d4801126bbaf762533a594e9cb1076a265c3bec73e15dba0a8e174f`.
That digest was measured at `b4feddb`, before the final operator-image pin commit; the published tarball digest is recorded from the tag build.

## Known limitations

- **Triage aid, not a gate.** Arniko cuts review noise; it does not replace review, and no finding is a compliance verdict or a certification.
- **Compliance mapping is evidence, not certification.** A `met` clause means this run produced the evidence and found no open finding. It is not an audit opinion or a declaration of conformity.
- **Scanner binaries are separate.** Arniko detects the scanners on `PATH` and reports each absent one as skipped.
- **Native VEX addon.** The package builds the addon when a Rust toolchain is present. Without one, the VEX API reports the engine as unbuilt.
- **Benchmark figures.** `docs/benchmarks.md` is the index of published figures. A figure without its corpus, rule configuration, command, date and engine version is not published.
