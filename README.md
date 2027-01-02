<div align="center">
  <img src="assets/banner.png" alt="Dirgha Scan: scanning that separates a clean repository from a scan that never ran" width="100%">

  <h1>Dirgha Scan (Arniko)</h1>

  <p><strong>Security scanning that separates a clean repository from a scan that never ran.</strong></p>
</div>

Dirgha Scan is the scanning module of Dirgha. Every agent action gets a rule, an owner, and a receipt. Dirgha is security, control and payment infrastructure for enterprise agents and robots.

**Status: Preview.** The source is available today. `@dirgha/arniko` 0.4.0 is published on npm and tagged `v0.4.0`; 0.4.1 is prepared for the next patch release.

This repository is the module's source. It installs as `arniko`, and Dirgha calls it as the module `scan`.

## What it is

Dirgha Scan runs local security scanners over a repository, an infrastructure tree or a container image, traces code-graph reachability to decide whether a finding can be reached at all, and records which scanners really ran.

A standard scanner returns a flat list of alerts. It does not say whether a request can reach the flagged code, and it does not say whether every requested scanner ran. A missing scanner binary and a genuinely clean repository produce the same empty output, so "nothing found" is the least trustworthy result a scanner can give you. Dirgha Scan is built so that result cannot happen quietly.

## What it does

- **Runs the scanners you asked for, and counts them.** Source, secrets, container images, infrastructure, model and prompt surfaces, and supply chain. Three transports: a scanner CLI on `PATH`, an HTTP service, and adapters that run in process. The registry is `scanners` in [`src/scanners/index.ts`](src/scanners/index.ts), so the list is the code.
- **Reports coverage including the gaps.** Every requested scanner appears in the coverage summary, with the ones that did not run named. When no scanner completes, the run says why and exits non-zero.
- **Gives every finding a state.** `exploitable`, `reachable`, `present`, `unreachable`, `not_applicable` or `unknown`, and each state requires the evidence it claims.
- **Traces reachability from code to a route or handler.** A call graph over 33 languages with no model call in the path, so the same tree gives the same answer twice.
- **Emits one document.** `arniko.findings/2` is the source of truth, and the CLI table, JSON, SARIF and MCP views are projections of it, so the views cannot disagree.

Two findings from one rule show the difference:

```
STATE       | SEVERITY      | CONFIDENCE        | FILE:LINE      | FIRST HOP    | SCANNER
------------+---------------+-------------------+----------------+--------------+---------
Reachable   | high severity | medium confidence | src/app.ts:8   | GET /convert | opengrep
Unreachable | high severity | high confidence   | src/app.ts:13  | -            | opengrep
```

The first sits in a route handler a request reaches. The second sits in a function nothing calls. The scanner saw both as the same line of text.

## How it works

```text
repo / IaC / image
      │
      ▼
 adapters ──▶ findings ──▶ reachability ──▶ states + evidence
      │                (call graph, no model)
      ▼
 coverage summary (ran / did not run)
      │
      ▼
 arniko.findings/2 ──▶ CLI · JSON · SARIF · MCP
```

Reachability decides whether a finding is `reachable`, `unreachable` or `unknown`. Proof-by-execution runs a supported case inside a Docker container and records whether the bug reproduced. Neither step asks a model to guess.

Interfaces: the CLI, an HTTP API, an MCP server and a Docker image. The same run can be started from CI and read from an agent.

## Install

Requires Node.js 22.13 or newer.

```bash
npm install -g @dirgha/arniko
arniko scan .
```

`@dirgha/arniko` 0.4.0 is published on npm. Install the published release with `npm install -g @dirgha/arniko`, or use the source install below for 0.4.1.

Inside Dirgha:

```bash
npm install -g @dirgha/code
dirgha scan .
```

`dirgha scan` uses the local scan engine (built-in secret scanner, plus `gitleaks`, `semgrep` and `trivy` when they are on `PATH`) and reports a missing scanner as not run. Install `@dirgha/arniko` when you want the full Dirgha Scan engine (14-language reachability, IaC checks, VEX, MCP server and HTTP API) or when you want the scanner without the agent.

The package builds its native VEX addon when a Rust toolchain is present. Without one, the VEX API reports the engine as unbuilt.

From source:

```bash
git clone https://github.com/Dirgha-AI/arniko.git
cd arniko
pnpm install --frozen-lockfile
pnpm build
pnpm link --global          # puts `arniko` on your PATH
```

Container:

```bash
docker build -t arniko .
docker run --rm -p 3010:3010 -v "$PWD:/work" arniko scan /work
```

Scanner binaries are separate. A scanner Dirgha Scan cannot find is reported as not run, never as a clean result.

### MCP server

One command serves the scanner to an agent harness over stdio, with no global install:

```bash
npx -y @dirgha/arniko mcp
```

It serves four read-only tools: `arniko_scan_path`, `arniko_get_scan`, `arniko_scan_findings` and `arniko_shield_check`. A host entry is that command:

```json title="claude_desktop_config.json, or Cursor's ~/.cursor/mcp.json"
{"mcpServers": {"arniko": {"command": "npx", "args": ["-y", "@dirgha/arniko", "mcp"]}}}
```

```json title=".vscode/mcp.json"
{"servers": {"arniko": {"type": "stdio", "command": "npx", "args": ["-y", "@dirgha/arniko", "mcp"]}}}
```

The tool reference, the finding shape and the entries for OpenCode and Hermes are in [`website/docs/reference/mcp.md`](website/docs/reference/mcp.md).

## Run a scan

```bash
arniko scan .                                          # every adapter available on this machine
arniko scan . --format sarif -o out.sarif
arniko scan --tools <adapter1,adapter2> --format json -o scan.json
arniko compliance --findings scan.json -o compliance.md
```

Every scan prints the coverage summary, so the scanners that did not run are in the output next to the ones that did.

The exit contract for `scan` and `ci`:

| Exit | Meaning |
|---|---|
| 0 | The scan completed and no finding crossed the gate |
| 1 | A finding crossed the gate, or the scan failed after its scanners ran |
| 2 | Inconclusive: no scanner completed, some requested scanners did not finish, or every finding is `unknown` |
| 3 | Usage or configuration error |

## Accuracy

Two numbers decide what a scan is worth, and both depend on which rules ran. That is why the figures are not tabulated here. A number without its corpus, rule configuration, command, date and engine version is not a measurement, and a README table is where it loses them.

[`docs/benchmarks.md`](docs/benchmarks.md) is the index. It carries the figures this repository publishes, each with the run that produced it, and it states plainly which figures are pending a re-run. The file-level table that stood here until 22 December 2026 was withdrawn on that date; nothing in it may be quoted.

The OWASP Java 1.2 re-run is committed: the default-install line and the pinned `semgrep-rules` line are rows in the index, and [`docs/benchmark-owasp-java.md`](docs/benchmark-owasp-java.md) is rendered from the fresh result documents. The OWASP Python 0.1 default-install line was re-run on 24 December 2026 and is a row in the index too; [`docs/benchmark-owasp-python.md`](docs/benchmark-owasp-python.md) carries the CWE-matched figures. The classes and their reasons in [`docs/java-first-party-recall.md`](docs/java-first-party-recall.md) say which Java classes a first-party pack is weakest on, re-derived from the fresh default-install run.

On real code rather than a labelled suite, [`docs/benchmark-real-repos.md`](docs/benchmark-real-repos.md) reports the default install over 32 public repositories. It covers 166 findings on 1,630,799 non-blank lines, and the precision of the 136 non-informational alerts under three independent model reviewers with an adjudication pass.

What these numbers are for: cutting triage noise, not replacing review. The crypto pack catches a subset of cases and supplements manual review. No container-verification coverage exists on the synthetic corpora, and those cases return `inconclusive` rather than a guess.

Each row carries its corpus, rule configuration, digest, date and engine version in [`docs/benchmarks.md`](docs/benchmarks.md), with the command that reproduces it.

## Compliance mapping

`arniko annex` writes a clause-by-clause evidence annex for IEC 62443-4-2, the EU Machinery Regulation and the Cyber Resilience Act. `arniko compliance` maps findings to the same clauses. The cited clause table is [`docs/regulatory-mapping.md`](docs/regulatory-mapping.md); the operator guide is [`docs/annex.md`](docs/annex.md).

The mapping is evidence for your own review, not a certification.

## Scope and roadmap

- **Single sign-on is planned.** Access today is bearer API keys resolved to a user, an organisation and a role; SAML, OIDC and SCIM are scheduled post-pilot.
- **Single-process today.** One API process serves scans; leader election, a shared queue and replicas are planned for high availability.
- **Self-hosted today.** Nothing runs at a public address; a hosted tier is planned.
- **Reachability covers 33 languages** with JSX partial. The bound languages are TypeScript, JavaScript, Python, Java, Kotlin, Scala, Go, Ruby, PHP, C, C++, C#, Swift and Rust. The rest are Bash, Lua, JSON, XML, YAML, HTML, R, Lisp, Clojure, Scheme, Julia, OCaml, Cairo, Circom, Jsonnet, Solidity, Move, Hack and Dart.
- **Compliance mapping is evidence, not certification.** `arniko compliance` maps findings to framework controls as material for your own review; the cited EU CRA and IEC 62443 table is [`docs/regulatory-mapping.md`](docs/regulatory-mapping.md). SOC 2, ISO 27001 and an independent penetration test are scheduled post-pilot milestones.
- **Rule packs decide the result.** The shipped pack is a choice, and a different pack gives different numbers on the same tree. Scan reports which pack ran.

## Links

- **Documentation:** [`website/docs`](website/docs) · **Limits:** [`website/docs/project/limits.md`](website/docs/project/limits.md)
- **Benchmarks:** [`docs/benchmarks.md`](docs/benchmarks.md) · **Java recall detail:** [`docs/java-first-party-recall.md`](docs/java-first-party-recall.md)
- **Security:** email [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject
- **Dirgha:** [github.com/Dirgha-AI/dirgha](https://github.com/Dirgha-AI/dirgha)

Apache-2.0.
