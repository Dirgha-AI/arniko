<div align="center">
  <img src="assets/banner.png" alt="Arniko — code, infrastructure and supply-chain scanning that states what it proved" width="100%">

  <h1>Arniko</h1>

  <p><strong>Security scanning that separates a clean repository from a scan that never ran.</strong></p>
</div>

Arniko runs local security scanners over a repository, an infrastructure tree or a container image, traces code-graph reachability to decide whether a finding can actually be reached, and records which scanners really ran.

A standard static scanner returns a flat list of alerts. It does not say whether a request can reach the flagged code, and it does not say whether every scanner you asked for actually executed. A missing scanner binary and a genuinely clean repository produce the same empty output, so "nothing found" is the least trustworthy result a scanner can give you.

Arniko is built so that result cannot happen quietly. Every finding carries a state and the evidence that state requires, and every requested scanner appears in the coverage summary — including the ones that did not run. When no scanner completes, the run names the reason and exits non-zero.

Two findings from one rule show the difference:

```
STATE       | SEVERITY      | CONFIDENCE        | FILE:LINE      | FIRST HOP    | SCANNER
------------+---------------+-------------------+----------------+--------------+---------
Reachable   | high severity | medium confidence | src/app.ts:8   | GET /convert | opengrep
Unreachable | high severity | high confidence   | src/app.ts:13  | -            | opengrep
```

The first sits in a route handler a request reaches. The second sits in a function nothing calls. The scanner saw both as the same line of text.

**Contents** · [What it does](#what-it-does) · [Install](#install) · [Run a scan](#run-a-scan) · [Read the output](#read-the-output) · [Coverage](#coverage-a-scanner-that-did-not-run-is-not-a-clean-result) · [Reachability](#reachability-is-measured-not-asserted) · [Proof layer](#the-proof-layer) · [Limits](#limits) · [Detection](#what-it-detects) · [Commands](#commands) · [API and Docker](#api-and-docker) · [Configuration](#configuration) · [Development](#development) · [Credits](#credits)

## What it does

- **Runs every adapter in the scanner registry.** Source code, secrets, container images, infrastructure, model and prompt surfaces, supply chain. Three transports: a scanner CLI on `PATH`, an HTTP service, and adapters that run in process. The registry is `scanners` in [`src/scanners/index.ts`](src/scanners/index.ts), and that file is the count.
- **Emits one document.** Every scan writes `arniko.findings/2`, a JSON Schema 2020-12 document. The CLI table, the JSON, SARIF and the MCP tools are projections of it, so they cannot disagree.
- **Gives every finding a state.** `exploitable`, `reachable`, `present`, `unreachable`, `not_applicable` or `unknown`. Each state requires specific evidence, and the schema rejects a document that claims a state without it.
- **Answers reachability from code.** A tree-sitter graph over fourteen languages traces a finding back to a route, a command or a request handler, and records the path hop by hop.
- **Proves before it claims.** A generated check runs in a container. A finding becomes `exploitable` only when that check produced the effect, and `arniko scan --prove` runs those checks on the findings a path was proved for.
- **Checks both sides of a pull request.** `arniko ci` scans the diff and reports what changed. A new finding is a regression, and a retired one is a fix or a deleted file.
- **Reports coverage.** Every requested scanner appears in the output, including the ones that did not run, with a finite reason.
- **Checks infrastructure as code.** Terraform, Terraform state, Kubernetes manifests, Dockerfiles, CloudFormation, ARM templates and exported Azure resources, Cloud Asset Inventory exports, and the IAM policy documents of all three clouds. A declarative check pack under [`rules/iac/`](rules/iac) judges them, one YAML file per framework, and that directory is the count. Each check carries a violation, a compliant twin and an absence case as a fixture. Most name the Checkov check they reimplement, and [`docs/iac-coverage.md`](docs/iac-coverage.md) says which. A value the reader cannot evaluate reports `unknown` with the expression quoted. A file it cannot parse is named. A file it sets aside, such as an unrendered template, is named too. A tree with no resource to judge is `skipped`, never `completed`.
- **Writes a real SBOM.** CycloneDX 1.5 or SPDX 2.3 from the manifests and lockfiles of npm, PyPI, Go modules, Maven and Gradle, Cargo, RubyGems, Composer and NuGet. Hashes come from the lockfile and licenses from what the tree states. A license it could not read is omitted and counted, and a dependency the tree does not pin is listed as unresolved rather than written at a guessed version.
- **Orders the queue.** Severity, reachability, exposure, exploitability and asset value multiply into a triage order, with an SLA class per finding.

## Install

Node 22.13 or newer and pnpm. The graph stores its index in `node:sqlite`, which is built into Node from 22.13. The CLI needs no database and no configuration file.

Linux is the supported platform: CI runs the suite on `ubuntu-24.04` and the release artifacts are built and verified there. On Windows, run the suite and the scanners in WSL2 or a Linux container, because several scanner fixtures and binaries are POSIX. macOS is not covered by CI, so treat it as best-effort rather than a supported target.

```bash
git clone https://github.com/Dirgha-AI/arniko.git
cd arniko
pnpm install --frozen-lockfile
pnpm build
npm link          # puts `arniko` on your PATH
arniko --version
arniko doctor     # Node, scanner binaries, rules, advisory DB; names each fix
```

The package is `@dirgha/arniko` and it is not on npm, so there is no `npm install -g @dirgha/arniko`. The `npm link` step is what makes the plain `arniko` command in the examples below work. Without it, run `node dist/cli.js` in place of `arniko`. Older text used `pnpm link --global`. pnpm removed that flag in v10. On pnpm 12 it exits 2 and no `arniko` command appears. That failure was measured verbatim on 2026-12-05. See [`docs/competitive-dryrun-2026-12.md`](docs/competitive-dryrun-2026-12.md).

No build on this machine? The container path builds from the same clone with `docker build -t arniko .`. The image carries no scanner binaries. CLI scanners report `skipped` with the install command named. In-process scanners still run. See [`docs/docker.md`](docs/docker.md). One honesty note: the container install case could not complete on the 2026-12-05 dry-run host. Its disk was 100% full and the image build ran out of space at the runtime layer. The build stage, including `pnpm build`, succeeded. See [`docs/competitive-dryrun-2026-12.md`](docs/competitive-dryrun-2026-12.md).

`pnpm build` compiles TypeScript and then tries to build the native VEX addon. It skips that step when no Rust toolchain is present, and `/health` reports which engine the process loaded. Set `ARNIKO_SKIP_NATIVE_BUILD=1` to skip it deliberately.

Packaged installs are built and checked, and none of them is published yet. The formula, the `.deb`, the `.rpm`, the container image and the GitHub Action come from `scripts/package.sh`. `scripts/verify-install.sh` installs each one into a clean container and runs a scan there. [`docs/distribution.md`](docs/distribution.md) lists the paths, the checksums and what each one installs.

Scanner binaries are separate. Arniko runs the ones on `PATH` and reports the rest as skipped, so a scan without them is honest but short. Put the binary somewhere already on your `PATH`:

```bash
curl -fsSL -o /usr/local/bin/opengrep \
  https://github.com/opengrep/opengrep/releases/download/v2.0.0/opengrep_linux_x86
chmod +x /usr/local/bin/opengrep
opengrep --version
```

That URL is the Linux x86 build. Replace the asset name for macOS or ARM.

## Run a scan

```bash
arniko scan --target .                                  # default tool set
arniko scan --target . --tools opengrep,betterleaks      # two engines
arniko scan --target . --all                            # everything runnable here
arniko scan --target . --format sarif --output out.sarif
arniko scan --target . --no-graph                        # scanner output only
arniko scan --image alpine:3.19                          # a container image
```

With `--format json` or `--format sarif`, stdout carries the document and nothing else. Progress and the scanner summary go to stderr, so the output pipes.

Opengrep fetches rules from a registry unless it is pointed at a local set. Air-gapped installs set `OPENGREP_RULES` to a rule file or directory. A rule source that does not exist is reported `skipped` with the path named.

`arniko scan --image <ref>` scans a container image instead, through trivy. The run reports the digest the reference resolved to, and the OS with whether it is end-of-support. It reports how many packages were matched and the advisory database's version, build time, directory and freshness. It also prints one line for each thing it could not inspect.

An image reference that does not exist is a failure, not an empty result. An image can carry no package axis: no operating system, no installed-package database, or a distribution version no advisory feed covers. It still gets the rest of its analysis, and the report says `Packages: not applicable` with the reason.

Findings an expired database did produce are still reported, with `stale` beside them. A stale answer labeled stale is worth more than no answer. Only an *empty* result against one is refused.

Trivy's database is the operator's. `trivy image --download-db-only` writes it into `TRIVY_CACHE_DIR`, and then `TRIVY_SKIP_DB_UPDATE=true` keeps a scan offline. Arniko passes `--cache-dir` itself, from `TRIVY_CACHE_DIR` and then `~/.cache/trivy`. A cache configured only in a `trivy.yaml` is not the one a scan will use, so an air-gapped install sets `TRIVY_CACHE_DIR`.

## Read the output

| State | Claims | Required evidence |
|---|---|---|
| `exploitable` | A check ran and produced the effect | An executed proof |
| `reachable` | Input from an entry point reaches the sink | A recorded path |
| `present` | A scanner reported it; reachability not determined | Scanner output |
| `unreachable` | An analysis completed and found no route | A graph analysis |
| `not_applicable` | A policy rule excluded it | The rule id |
| `unknown` | It could not be analyzed | The reason |

Nothing is ever called clean. A run reports findings in an analyzed subset and names the subset. `unknown` is never folded into `unreachable`, because "we could not tell" and "we looked and found nothing" are different facts.

## Coverage: a scanner that did not run is not a clean result

One module decides what "nothing found" means for every adapter, so no adapter gets to decide it alone.

1. A non-zero exit that carries a report is not a failure. TruffleHog exits 183 when it finds secrets.
2. Exit 0 with an empty report is a failure, not a clean scan.
3. A report that does not parse is a parse error, including valid JSON of the wrong shape.
4. A tool that writes only diagnostics to stderr has failed, and its last line becomes the reason.
5. Only the tool's own declaration may call a report clean.

Run the same scan with the binary removed and the run says so:

```text
SCANNER  | STATUS    | DURATION | FINDINGS
---------+-----------+----------+---------
opengrep | skipped   | -        | 0
  opengrep CLI not found (checked `opengrep --version`); install from https://github.com/opengrep/opengrep#installation
1 scanner(s) skipped and did not check anything: opengrep

Scan did not run: no scanner completed a scan: opengrep skipped (...)
```

The exit code is 1. No findings table is printed.

## Reachability is measured, not asserted

The graph parses the repository with tree-sitter, builds a call graph and a value-flow graph, and traces a finding to an entry point. No model is called.

The repository records a validation against four known vulnerabilities, each from a published advisory naming the pre-fix file and line. One was answered with a full path. One was answered with the right function and no proven value path. Two were missed, and each miss is explained in [`src/graph/README.md`](src/graph/README.md).

Treat `unreachable` as "the graph found no route". It is not a claim that no route exists. An unresolved call counts as no route, and only 41% of internal calls in the measured repository resolved to a function that repository defines.

## The proof layer

`exploitable` is the one state Arniko refuses to infer. A check is generated from the finding's CWE, run in a container with no network, and read from the report the framework wrote. Three verdicts exist, and `inconclusive` is not a soft `proven`.

```bash
arniko verify --finding src/users.ts:12 --cwe CWE-89
```

Templates exist for CWE-89, CWE-78, CWE-22 and CWE-95, with vitest, jest and pytest. Every other CWE returns `inconclusive` with the reason. Docker is required, because a result produced without isolation has to mean something.

## Limits

These are the boundaries that decide what a scan can be trusted to say. [`docs/LIMITS.md`](docs/LIMITS.md) is the short repository list, and [`website/docs/project/limits.md`](website/docs/project/limits.md) states each with the file that decided it.

- **No single sign-on.** Access is bearer API keys resolved to a user, an organization and a role. No SAML, OIDC or SCIM.
- **No high availability.** One API process serves scans. No leader election, no shared queue, no replicas.
- **No hosted tier.** Nothing is published at a public address, and the license gate that would govern a hosted service has no service to govern.
- **No comparison against another engine.** Arniko wraps engines that already exist. `arniko benchmark` scores a corpus of labelled cases against labels this project wrote, never against a rival tool. The labels are ours, so the figure measures how well Arniko finds what Arniko decided a vulnerability looks like, and it is not comparable with an external suite. Every figure and what produced it is in [`docs/benchmarks.md`](docs/benchmarks.md).
- **Reachability covers fourteen languages**, with JSX partial: TypeScript, JavaScript, Python, Java, Kotlin, Scala, Go, Ruby, PHP, C, C++, C#, Swift and Rust. Rust call graphs read `crate::` paths, `impl` methods and the handler declarations of Actix, Axum, Rocket, Warp and Tonic.
- **Compliance mapping is evidence, not certification.** `arniko compliance` maps findings to SOC 2, ISO 27001:2022, PCI DSS 4.0.1, NIS2 Article 21, IEC 62443-4-2 and NIST SP 800-53 Rev. 5 controls. That mapping is material for your own review. It is not a claim that this project holds a certification or a report; SOC 2, ISO 27001 and an independent penetration test are scheduled work, not yet obtained. The same status is published in the [DPA](https://dirgha.ai/dpa) and on the [security page](https://dirgha.ai/security).

## What it detects

Detection depends on which rules ran, so a figure belongs beside its corpus, rule configuration, command and date. [`docs/benchmarks.md`](docs/benchmarks.md) indexes every published figure, and a row names those five things plus the engine version that stamped it.

The shipped pack beats both opt-in packs on Python, and on Java it trades recall for a lower false-positive rate than the pinned pack.

## Commands

| Command | Purpose |
|---|---|
| `scan` | Run scanners against a target |
| `ci` | Scan both sides of a pull request, diff, gate, and print the comment |
| `cost` | Preview CPU seconds and model tokens before a scan |
| `verify` | Run one executable check and print the proof record |
| `sbom` | Write an SBOM (CycloneDX 1.5 or SPDX 2.3) for every ecosystem in the tree |
| `compliance` | Map a scan's findings to the controls six frameworks name |
| `iac` | Check Terraform, Kubernetes, Dockerfiles, CloudFormation, ARM and GCP asset exports |
| `context` | Measure how exposed each deployed service is |
| `benchmark` | Score the labeled corpus: recall, precision, false negatives |
| `loop` | Compare two scan documents: state transitions and tasks |
| `graph` | Build the code graph, trace or classify findings |
| `mcp` | Serve four read-only tools over MCP on stdin and stdout |
| `shield` | Check one input string, or print shield metrics |
| `dashboard` | Start the HTTP API |

Exit codes for `scan`: 0 when the run completed and nothing crossed the gate, 1 when the gate failed or no scanner completed. A usage error returns 2: an unknown format, an unreadable baseline or VEX file, `--fail-on-new` without a baseline. The gate is `--fail-on <severity>`, `critical` by default, and it does not count a finding a baseline or a VEX document excluded. A machine format (`json`, `sarif`, `junit`, `gitlab`, `github`, `checkstyle`, `csv`) writes the document to stdout and everything else to stderr.

The nine formats, baselines, `arniko:ignore` comments and VEX in and out are in [`docs/formats.md`](docs/formats.md).

`arniko compliance` reads one scan document and writes the report an auditor asks for: the controls each framework reaches, the findings under each, and every finding the table cannot place.

```bash
arniko scan --tools opengrep,trivy --format json -o scan.json
arniko compliance --findings scan.json -o compliance.md
arniko compliance --findings scan.json --frameworks nis2,iec62443 --format json
```

The report lists the scanners that failed or never ran before it lists any control, because a quiet control is only quiet when the scanner ran. [`docs/compliance.md`](docs/compliance.md) describes the model.

## API and Docker

The API needs a bearer token for every `/api/*` request, carries organizations, projects and roles, and answers 404 for another tenant's scan. `/health`, `/ready` and `/metrics` are unauthenticated by design.

```bash
docker build -t arniko .
docker run --rm -p 3010:3010 \
  -e ARNIKO_DATABASE_URL=postgres://user:pass@host:5432/arniko \
  -e ARNIKO_API_KEYS=replace-with-a-long-random-string \
  arniko
```

The image installs no scanner binaries, so a scan inside it reports every CLI adapter skipped. Extend it with the ones you intend to use. With `ARNIKO_DATABASE_URL` set, the container applies the migrations in `drizzle/` and verifies every column the code reads. A database it cannot use aborts startup, instead of serving a deployment that cannot persist a scan.

## Configuration

The CLI reads no configuration file. The server reads its settings from the environment, and every one of them has a default except a credential in production.

```bash
ARNIKO_DATABASE_URL=postgres://user:pass@host:5432/arniko
ARNIKO_API_KEYS=key1,key2           # at least 16 characters each; hashed at boot
ARNIKO_DEPLOYMENT=self-hosted       # or hosted, which applies the license gate
ARNIKO_GRAPH=0                      # turn reachability off for every scan
ARNIKO_GRAPH_INDEX=./.arniko        # where the graph index lives
OPENGREP_RULES=./rules              # opengrep rule files, for offline scans
ARNIKO_POLICY_RULES=./rules.json    # suppress or escalate after the scan
```

[`website/docs/reference/configuration.md`](website/docs/reference/configuration.md) lists the rest, including the log level, the shutdown budget and the alert integrations.

### Your own checks

Policy rules reclassify what a scanner reported. A check finds something new, and you can write one without forking Arniko. A declarative document names files and a text pattern. An infrastructure pack judges Terraform, Kubernetes, CloudFormation, Dockerfile and IAM resources in the format the shipped pack already uses.

A plugin module covers the rest. Each is proven by fixtures that must fire on a vulnerable file and stay quiet on a clean one.

```bash
arniko check test .arniko/checks     # fail if a check does not fire on its fixture
arniko scan --target . --tools custom
```

The format, the plugin entry point, the compatibility contract and the harness are in [`docs/extensions.md`](docs/extensions.md).

## Documentation

The site in `website/` builds from this repository.

```bash
pnpm docs:build     # install into website/, then build
pnpm docs:serve     # serve the built site
pnpm docs:check     # sentence register and external links
```

`pnpm docs:check` enforces two measurements. Median sentence length and its 90th percentile, because documentation is written to a register rather than a taste. And every external URL, because a dead link in this file is a dead link a reader finds before we do.

Release history is in [`CHANGELOG.md`](CHANGELOG.md): what changed, why it matters, and the file that carries it.

Nothing is published at the site's target address today. The build is what `pnpm docs:build` produces.

## Development

```bash
pnpm install --frozen-lockfile
pnpm typecheck       # tsc --noEmit
pnpm lint            # biome
pnpm test            # vitest
pnpm test:coverage   # vitest with the coverage floor
cargo test --workspace   # the Rust crates
```

### Platform

Arniko targets Linux. CI runs the suite on `ubuntu-24.04`, and the release
artifacts are built and verified there.

macOS is best-effort. CI does not run there, and no release artifact is verified
on it.

Windows is not a supported native target. The suite is not green on Windows, and
the failures are environmental rather than product defects. They fall into three
groups.

Some fixtures run through a POSIX shell. Others need a scanner binary the machine
does not have, or the Java runtime the JVM reachability tests use.

The suite's count belongs to the run that produced it, not to this file.
[`website/docs/project/status.md`](website/docs/project/status.md) records what was verified and which checks a reader can repeat.

On Windows, run the suite in WSL2 or a Linux container. That is the only
supported Windows path, and it is what CI runs.

Three gates come before a pull request is merged.

1. **Tests.** Every new behavior has a test, and that test fails against the code before the change.
2. **An adversarial audit, by the author, against the author's own work.** Look for the failure classes this repository has already shipped. A failed analysis can read as clean. A state can outrun its evidence. A cache can go stale. A claim can rest on no command.
3. **A review by somebody who did not write the change.** Findings are fixed or rebutted with a reason, never dropped.

`tests/scanners/false-clean-contract.test.ts` drives every CLI adapter through the adversarial shapes. `tests/contract/schema-types.test.ts` validates one fixture set against both the schema and the TypeScript types.

## Credits

Written and maintained by Salik Shah.

Sabin Ranjit builds and reviews the verification harness, the proof layer that decides when a finding may be called exploitable.

The LLM vulnerability taxonomy and several attack primitives derive from [DeepTeam](https://github.com/confident-ai/deepteam) by Confident AI (Apache-2.0). Full attribution is in [`NOTICE`](NOTICE).

## License

Apache-2.0 OR MPL-2.0. Full text in [`LICENSE`](LICENSE) and [`LICENSE-MPL-2.0`](LICENSE-MPL-2.0).

Copyright Salik Shah | Dirgha AI. The "Dirgha" name, logo and product family are trademarks of Dirgha AI. The code is open; the brand is not. A fork must rename the product and remove the branding before distribution. Nominal use, as in "a fork of Arniko", is fine.

- Security issues: [`hello@dirgha.ai`](mailto:hello@dirgha.ai), never a public issue. See [`SECURITY.md`](SECURITY.md).
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [`CLA`](CLA.md).
- Repository: https://github.com/Dirgha-AI/arniko
- Part of the [Dirgha Suite](https://github.com/Dirgha-AI), alongside [Dirgha](https://github.com/Dirgha-AI/dirgha), [Lokahi](https://github.com/Dirgha-AI/lokahi) and [Abundance](https://github.com/Dirgha-AI/abundance).
