# The competitive analysis

Where Arniko stands against the OSS peers in each of its categories, what the
numbers say, and the phased roadmap that closes the gaps. Written 27 November
2026 from engine 0.3.0 at commit `0643d82`.

Peer figures come from public sources named in each row. Arniko figures come
from this repository's own measured runs, with the command beside each one.
No figure here is quoted from memory.

## How to read "parity"

Arniko is an orchestrator with first-party rules, not a single engine. Parity
is therefore per category, never global. Two categories are at parity today,
two are behind, and three are unserved against enterprise buyers.

The corpus numbers below measure how well Arniko finds what Arniko labelled.
The honest external yardsticks are the two OWASP suites. Both are in
[docs/benchmarks.md](benchmarks.md), with per-configuration commands.

## Category 1 — SAST engine: at parity, with one default-config gap

| Peer | What it is | Source |
| --- | --- | --- |
| Semgrep OSS | LGPL CLI, tree-sitter parsing, 30+ languages parse. Free depth is single-file (intraprocedural). Cross-file dataflow is in the paid platform. | [konvu.com](https://konvu.com/compare/semgrep-vs-codeql) (2026-10-19); [docs.semgrep.dev](https://docs.semgrep.dev/faq/comparisons/codeql) |
| Opengrep | Fork of Semgrep OSS that keeps cross-file dataflow free. v2.1.0 is current. | [github.com/opengrep](https://github.com/opengrep/opengrep/releases), v2.1.0 |
| CodeQL | Closed engine, free to use. Ten targets with deep cross-file dataflow, but it needs a buildable environment. | [faun.dev](https://faun.dev/toolbox/codeql-vs-semgrep) (2026); [docs.semgrep.dev](https://docs.semgrep.dev/faq/comparisons/codeql) |

Arniko drives Opengrep plus first-party packs, so its ceiling is Opengrep's.

- On the internal corpus (2026-11-24, 9 scanners, 52 cases): product recall
  97.6%, pooled recall 94.4%, pooled precision 44.0%. Command: `arniko
  benchmark`; report at [docs/benchmark-report.md](benchmark-report.md).
- On the OWASP suites, no figure is published here. The table this section
  carried from the 24 November 2026 runs was withdrawn on 22 December 2026. The
  OWASP Java 1.2 suite was re-run on 24 December 2026; the citable figures,
  including the default-install line, are rows in
  [docs/benchmarks.md](benchmarks.md), and the external comparator remains
  pending a committed run. The withdrawal does not change the structural finding
  below, which follows from which rules a default install runs rather than from a
  score.
- Re-run on 2026-11-27 with Opengrep 2.1.0 and Bandit 1.9.4 only: product
  recall 95.7% (22/23), pooled precision 65.3%, two false negatives
  (`marshal-cache-load`, `python-eval-expression`). 150 trees were excluded
  because the other seven scanners were not installed on this host.

**Verdict: too close to call.** The structural finding stands: the configuration
that scores best on both suites is an upstream pack that cannot ship, so a
default install is the weaker of the two. The committed Java re-run now carries
both lines in [docs/benchmarks.md](benchmarks.md); the Python default install is
still unmeasured.

## Category 2 — Reachability and proof: ahead on honesty, behind on proof rate

No OSS peer returns a per-finding state that separates "saw it", "path
recorded" and "proved exploitable" the way the contract document does.
CodeQL and Semgrep's paid platform do reachability but not proof.

- The 2026-11-24 corpus run labelled 18 caught cases reachable. The pipeline
  said `reachable` for 15 and `present` for 3. It proved `exploitable` for 0.
- The proof path needs a host that can apply container limits. This sandbox
  host cannot, which commit `80de659` documents.

**Verdict: the state model is ahead of every OSS peer. The exploit-proof rate
is the weakest number in the product.**

## Category 3 — Secrets: at parity

Gitleaks and Trufflehog are the OSS leaders. Trufflehog verifies keys live.
Arniko ships betterleaks and Trufflehog in the orchestration, and reads
history, remotes and encoded values (`src/secrets/history.ts`, `git.ts`,
`decode.ts`).

- Corpus 2026-11-24: betterleaks 7/7 recall at 87.5% precision; trufflehog
  5/5 at 83.3%. These are the two best precision figures of the nine.

**Verdict: parity, and the honest-state reporting is a differentiator neither
peer offers.**

## Category 4 — SCA and SBOM: behind on distribution

| Peer | What it is | Source |
| --- | --- | --- |
| Trivy | One binary: SBOM, CVEs, IaC, secrets, licences. Apache-2.0. | [butlermindhub.com](https://butlermindhub.com/blogs/how-to-generate-sbom-syft-trivy-cdxgen) (2026-11-16) |
| Syft + Grype | SBOM-first pair; Grype matches CVEs from a Syft SBOM. Apache-2.0. | [golinuxcloud.com](https://www.golinuxcloud.com/trivy-grype-container-scanning) (2026-09-03) |
| cdxgen | Richest source SBOM; CycloneDX 1.6, 1.7 and 2.0. | same [butlermindhub.com](https://butlermindhub.com/blogs/how-to-generate-sbom-syft-trivy-cdxgen) source |

Arniko scans dependencies through Trivy and Grype and speaks the VEX/CSAF
side through the Rust engine. What it cannot do yet is push an SBOM or a VEX
statement into a customer's Dependency-Track, which is where enterprises
consume them.

**Verdict: detection at parity. Distribution is the gap.**

## Category 5 — IaC: at parity on checks, behind on policy

Checkov, KICS and Trivy config are the OSS reference. Arniko drives Checkov,
KICS and Trivy config, and keeps a Checkov-compatible first-party pack
([docs/iac-coverage.md](iac-coverage.md)). Corpus 2026-11-24: Checkov 6/6 recall
at 62.3% precision.

The gap is the enterprise control frameworks: there is no OPA/Rego bridge, so
a buyer cannot gate on their own policy pack.

## Category 6 — Aggregation and workflow: no OSS competitor does this honestly

DefectDojo aggregates scanner output, deduplicates and tracks. It does not
verify, does not prove, and its deduplication is heuristic. Arniko's contract
document, states, provenance and differential CI have no direct OSS peer.
This is the defensible layer; the roadmap protects it first.

## Category 7 — MCP and agent surface: thin, like everyone

Semgrep runs a public MCP server. Most peers have nothing. Arniko's MCP
surface exists over one transport. Parity today, and the fastest category to
lead, because the SDK work is small.

## The gaps, ranked

| # | Gap | Evidence | Closes in |
| --- | --- | --- | --- |
| 1 | The strongest Python configuration needs an upstream set that cannot ship, so a default install is measured weaker | [docs/benchmarks.md](benchmarks.md), the citable set; [ADR-0027](decisions/0027-upstream-rule-sets-stay-opt-in.md) | Phase 1 |
| 2 | Exploit-proof rate is 0/18 on reachable corpus cases | [docs/benchmark-report.md](benchmark-report.md), per-state table | Phase 1 |
| 3 | Pooled precision 44% — triage burden falls on the user | [docs/benchmark-report.md](benchmark-report.md) | Phase 1 |
| 4 | No SBOM/VEX push to Dependency-Track | LAUNCH.md gaps table | Phase 2 |
| 5 | No policy-as-code bridge (OPA/Rego) | LAUNCH.md gaps table | Phase 2 |
| 6 | MCP over one transport only | LAUNCH.md gaps table | Phase 2 |
| 7 | No SSO or ticket-system integration | LAUNCH.md gaps table | Phase 2 |
| 8 | CI depends on the local Forgejo; GitHub-hosted blocked on billing | HANDOFF.md | Phase 3 |
| 9 | Proof needs cgroup v2 domain hosts; some enterprise VMs cannot | commit `80de659` | Phase 3 |

## Roadmap

### Phase 1 — make parity unambiguous (1 to 2 weeks)

1. Close the Python gap with rules we own, since the strongest configuration on
   both suites needs an upstream set that cannot ship
   ([ADR-0027](decisions/0027-upstream-rule-sets-stay-opt-in.md)). Work per class
   from the by-category breakdown in
   [benchmark-owasp-python.md](benchmark-owasp-python.md): SQL injection first,
   then command injection and path traversal. Each rule ships with a planted
   defect, a corrected fixture and a re-run. Acceptance is set by the re-run, not
   by the withdrawn table: the shipped pack's CWE-matched recall has to beat the
   pinned upstream pack's, with precision no worse than it.
2. Raise the proof rate. Triage the 18 reachable corpus cases; target
   `exploitable` on at least a third of them, each with the reason the rest
   stay `reachable`.
3. Lift product precision to 60% or better with ranking and dedup, without
   hiding a finding below the gate.

### Phase 2 — enterprise integrations (3 to 6 weeks)

4. Keycloak OIDC behind `src/auth/`, behind a decision record.
5. MCP over HTTP on the official TypeScript SDK, projecting
   `arniko.findings/2`.
6. SBOM/VEX export and push to Dependency-Track from the CSAF engine.
7. OPA bridge: findings to Rego input shape, plus a `--policy` gate flag.

### Phase 3 — distribution and scale (this quarter)

8. GitHub Actions on hosted runners when billing is enabled; the Forgejo
   runner stays the offline gate.
9. gVisor (`runsc`) fallback so `--prove` works on hosts without cgroup
   controllers.
10. Language packs to full recall on the corpus categories that re-ran below
    100%: deserialization and the C `marshal`/`eval` false negatives.

## Measurement

Every phase item ships with a number and a command, the way
[docs/benchmarks.md](benchmarks.md) does. A gap is closed when the number
that names it moves, not when the code merges.
