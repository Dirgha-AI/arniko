<div align="center">
  <img src="assets/banner.svg" alt="Arniko banner: security scanning that states what it proved" width="100%">
</div>

# Arniko

Security scanner that reports reachability, execution proof, and scanner coverage in one verifiable document.

## What is Arniko?

Arniko runs existing local scanners over a repository, an infrastructure tree, or a container image, then traces code-graph reachability to decide whether a finding can actually be reached. Every finding carries a state and the evidence that state requires, every requested scanner appears in the coverage summary, and a run where no scanner completes fails instead of reporting clean.

## Who is it for?

- Security and platform teams that need findings tied to evidence, not flat alert lists.
- Engineering teams gating pull requests and releases on what can actually be reached.
- Regulated enterprises that must show which scanners ran, which were skipped, and why.
- Auditors who need one document that the CLI, JSON, SARIF, and MCP views all project from.

## How it works

1. Registered scanner adapters run against the target: source, secrets, infrastructure, containers, and supply chain.
2. A tree-sitter code graph traces each finding back to a route, command, or request handler, hop by hop.
3. Every finding receives a state backed by the evidence that state requires, and coverage is reported for every requested scanner.
4. Optional executable checks run in isolated containers, and only an executed check can produce the strongest state.
5. The CLI table, JSON, SARIF, junit, GitLab, GitHub, checkstyle, and CSV outputs are projections of one scan document, so they cannot disagree.

| State | Claims | Required evidence |
|---|---|---|
| `exploitable` | A check ran and produced the effect | An executed proof |
| `reachable` | Input from an entry point reaches the sink | A recorded path |
| `present` | A scanner reported it; reachability not determined | Scanner output |
| `unreachable` | An analysis completed and found no route | A graph analysis |
| `not_applicable` | A policy rule excluded it | The rule id |
| `unknown` | It could not be analyzed | The reason |

A scanner that did not run is never folded into a clean result. A non-zero exit carrying a report is not a failure, exit zero with an empty report is a failure, an unparseable report is a parse error, and only the tool's own declaration may call a report clean. When no scanner completes, the run names the reason and exits non-zero.

## Install / quick start

Node 22.13 or newer and pnpm. The CLI needs no database and no configuration file.

```bash
git clone https://github.com/Dirgha-AI/arniko.git
cd arniko
pnpm install --frozen-lockfile
pnpm build
pnpm link --global          # puts `arniko` on your PATH
arniko --version
```

The package is not published to npm, so there is no global npm install. Without the global link, run the built CLI in place of the `arniko` command. Scanner binaries are separate: Arniko runs the ones on your `PATH` and reports the rest as skipped. Install Opengrep from its [installation instructions](https://github.com/opengrep/opengrep#installation) and confirm it answers on `PATH`; replace the asset for your platform.

```bash
arniko scan --target .                                  # default tool set
arniko scan --target . --tools opengrep,betterleaks      # two engines
arniko scan --target . --all                            # everything runnable here
arniko scan --target . --format sarif --output out.sarif
arniko scan --target . --no-graph                        # scanner output only
arniko scan --image your-registry/your-image:your-tag    # a container image
```

With a machine format, stdout carries only the document and everything else goes to stderr, so the output pipes. See [`docs/formats.md`](docs/formats.md) for formats, baselines, ignore comments, and VEX handling, and [`docs/distribution.md`](docs/distribution.md) for packaged installs.

## Trust and limits

- Nothing is ever called clean. A run reports findings in an analyzed subset and names the subset.
- Treat `unreachable` as the graph found no route, not as proof that no route exists. An unresolved call counts as no route.
- The labeled benchmark corpus was labeled by this project, so its figures measure performance against those labels and are not comparable with an external suite. Method and dated results live in [`docs/benchmarks.md`](docs/benchmarks.md).
- Compliance mapping is evidence for your own review, not a certification. SOC 2, ISO 27001, and an independent penetration test are scheduled work, not yet obtained.
- There is no single sign-on, no high-availability mode, and no hosted tier in this repository.
- Linux is the supported platform for the full suite. On Windows, run it in WSL2 or a Linux container.

## How it fits the Dirgha suite

Arniko is the verifiable security segment of the Dirgha spine: open scanning whose results carry their evidence, so downstream decisions can check what was actually proved.

- [Dirgha](https://github.com/Dirgha-AI/dirgha) is the deployable runtime that can invoke Arniko scanning locally or through its gateway profiles.
- [Lokahi](https://github.com/Dirgha-AI/lokahi) is the policy gate that can consume scan evidence when deciding whether an action may proceed.
- [Abundance](https://github.com/Dirgha-AI/abundance) is the payment segment whose pre-spend checks can fail closed on scanner results.
- [Dirgha Skills](https://github.com/Dirgha-AI/dirgha-skills) distributes open agent skills, including review procedures that pair with scan evidence.

## Frequently asked questions

### What happens when a scanner binary is missing?

The scanner is reported as skipped with the reason, the coverage summary names it, and if no scanner completes the run fails with a non-zero exit instead of printing an empty findings table.

### Can Arniko prove a vulnerability is exploitable?

Only when an executable check runs in an isolated container and produces the effect. Templates exist for a small set of weakness classes; every other case returns inconclusive with the reason rather than guessing.

### Does an unreachable finding mean the code is safe?

No. It means the graph analysis completed and found no route. If analysis could not determine reachability, the state is `unknown`, and the reason is recorded.

### How do CI, SARIF, and MCP outputs stay consistent?

They are projections of the same scan document, `arniko.findings/2`, so the table, JSON, SARIF, and MCP tools cannot disagree about a finding or its state.

### Where are benchmark results published?

Measured results, including corpus, rule configuration, reproducing command, and date, live in [`docs/benchmarks.md`](docs/benchmarks.md) and are linked from the canonical links below rather than repeated here.

## Canonical links

- [Benchmarks](docs/benchmarks.md)
- [Formats](docs/formats.md)
- [Compliance model](docs/compliance.md)
- [Distribution](docs/distribution.md)
- [Extensions](docs/extensions.md)
- [Project limits](website/docs/project/limits.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Security](SECURITY.md)
- [Support](SUPPORT.md)
- [License](LICENSE) and [LICENSE-MPL-2.0](LICENSE-MPL-2.0)
- [Third-party notices](NOTICE)
- [Releases](https://github.com/Dirgha-AI/arniko/releases)

Report vulnerabilities privately to [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject. See [SECURITY.md](SECURITY.md).

---

<div align="center">

[Website](https://dirgha.ai) · [GitHub](https://github.com/Dirgha-AI) · [X](https://x.com/salik) · [Sponsor](https://github.com/sponsors/Dirgha-AI) · [Contact](mailto:hello@dirgha.ai)

<sub>Dirgha builds open runtime, security, and payment infrastructure for enterprise agents and robots.</sub>

</div>
