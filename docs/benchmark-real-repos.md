# Real-repository precision study — the default install on 32 public repositories

> **Status, 28 December 2026.** This page is the pre-sprint baseline: the
> default install on 32 public repositories, 136 non-informational alerts,
> precision 14.8% (Wilson 95% CI 9.8–21.8%). After the reachability sprint and
> rule tightening (arniko#66), the same 32-repository study reports 64 alerts:
> 51 judged (20 TP, 30 FP, 1 abstain) at 40.0% precision, with reachability
> resolved for 35.3% of the kept alerts (up from 5.1%). The baseline figures
> remain the citable real-repository row; the after-sprint figures are recorded
> in `CHANGELOG.md` and ADR 0034.

Generated on 2026-12-24 by `benchmark/real-repos/scripts/render-report.mjs`.
Sources: `scan-summary.json`, `alerts.jsonl`, `annotation-items.jsonl`, `annotations-*.jsonl` and `precision.json` under `benchmark/real-repos/`.

## What was measured

- **Corpus:** 32 public open-source repositories in seven languages: Python, JavaScript/TypeScript, Java, Go, PHP, Ruby and C. All are under permissive licences (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause). Each is pinned at the commit in `scan-summary.json`. 7,603 source files and 1,630,799 non-blank source lines. Tracked files with a modelled source extension; vendored and generated directories excluded. Disjoint from the 19 training and 12 holdout repositories of the earlier rounds, and from OWASP Benchmark.
- **Configuration:** the default install: `arniko scan --target <repo-dir> --format json`, with no `--tools` and no rule source named. The scanners requested were `opengrep` 2.2.0, `arniko-secrets` 2.2.0, `arniko-iac`, `indirect-injection` and `agentic-security`. `opengrep` ran the first-party packs `arniko-core`, `arniko-python-web` 1.1.0 and `arniko-java-web` 1.0.0; the last only on targets with a `.java` file. `trufflehog` and `trivy` were not installed on the scan host and are reported as `skipped` (`binary_missing`) in every scan. Engine 0.2.2, code graph on.
- **Command:** `arniko scan --target <repo-dir> --format json -o <repo>.json`, one scan per repository. The exact commit, exit code and duration are in `scan-summary.json`.
- **Date:** 2026-12-24, 21:03–21:04 UTC. **Host:** an InstaBox sandbox (8 vCPU / 16 GB).

## Alert volume

| Metric | Value |
| --- | --- |
| Repositories | 32 (30 produced a contract document) |
| Source files / non-blank lines | 7,603 / 1,630,799 |
| Findings, all scanners | 166 |
| Findings excluding `agentic-security` informational notices | 136 |
| Alerts per 1,000 non-blank lines (all / excluding notices) | 0.102 / 0.083 |
| SAST (`opengrep`) alerts | 63 (0.039 per KLOC) |
| Secrets (`arniko-secrets`) alerts | 61 |
| IaC (`arniko-iac`) alerts | 12 |
| `agentic-security` informational notices | 30 (one per scanned repository) |

### By scanner

| Scanner | Findings | Share |
| --- | ---: | ---: |
| `opengrep` | 63 | 38.0% |
| `arniko-secrets` | 61 | 36.7% |
| `agentic-security` | 30 | 18.1% |
| `arniko-iac` | 12 | 7.2% |

### By severity

| Severity | Findings |
| --- | ---: |
| critical | 18 |
| high | 42 |
| medium | 71 |
| low | 5 |
| info | 30 |

### By rule (top 20)

| Scanner | Rule | Findings |
| --- | --- | ---: |
| `arniko-secrets` | `arniko.secret.basic-auth-url-password` | 42 |
| `agentic-security` | `unknown` | 30 |
| `opengrep` | `arniko.deserialization.python` | 14 |
| `opengrep` | `arniko.weak-crypto.php` | 11 |
| `opengrep` | `arniko.weak-crypto.python` | 9 |
| `arniko-secrets` | `arniko.secret.private-key-block` | 8 |
| `opengrep` | `arniko.weak-crypto.java` | 6 |
| `arniko-secrets` | `arniko.secret.github-token` | 6 |
| `opengrep` | `arniko.weak-random.java` | 5 |
| `arniko-secrets` | `arniko.secret.adyen-api-key` | 3 |
| `opengrep` | `arniko.hardcoded-credentials.javascript` | 3 |
| `arniko-iac` | `ARNIKO_DOCKER_LAST_USER_NOT_ROOT` | 3 |
| `arniko-iac` | `ARNIKO_DOCKER_USER_DECLARED` | 3 |
| `arniko-iac` | `ARNIKO_DOCKER_HEALTHCHECK` | 3 |
| `opengrep` | `arniko.path-traversal.php` | 3 |
| `opengrep` | `arniko.hardcoded-credentials.java` | 2 |
| `arniko-iac` | `ARNIKO_DOCKER_NO_APT` | 2 |
| `opengrep` | `arniko.deserialization.ruby` | 2 |
| `opengrep` | `arniko.path-traversal.c` | 2 |
| `opengrep` | `arniko.hardcoded-credentials.php` | 2 |

### By repository

| Repository | Commit | Licence | Non-blank lines | Findings | SAST | Secrets | IaC | Notices | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| flask | `49943b5a94` | BSD-3-Clause | 14,119 | 2 | 1 | 0 | 0 | 1 | 2 |
| requests | `76dfda3dbb` | Apache-2.0 | 9,841 | 9 | 3 | 5 | 0 | 1 | 1 |
| jinja | `b09c8735ac` | BSD-3-Clause | 18,825 | 8 | 7 | 0 | 0 | 1 | 2 |
| httpx | `e347fb5e93` | BSD-3-Clause | 14,376 | 15 | 1 | 13 | 0 | 1 | 2 |
| express | `43fca52d28` | MIT | 18,004 | 3 | 2 | 0 | 0 | 1 | 2 |
| axios | `c044b62edc` | MIT | 48,342 | 8 | 2 | 5 | 0 | 1 | 1 |
| fastify | `683453c473` | MIT | 73,402 | 1 | 0 | 0 | 0 | 1 | 2 |
| gson | `e44a74aa31` | Apache-2.0 | 53,521 | 1 | 0 | 0 | 0 | 1 | 2 |
| commons-lang | `9f8fbc028f` | Apache-2.0 | 203,680 | 3 | 2 | 0 | 0 | 1 | 2 |
| gin | `69f6a43952` | MIT | 22,342 | 2 | 0 | 1 | 0 | 1 | 1 |
| cobra | `7e34714457` | Apache-2.0 | 14,399 | 1 | 0 | 0 | 0 | 1 | 2 |
| symfony-console | `eb4702f0b1` | MIT | 54,090 | 5 | 0 | 0 | 4 | 1 | 2 |
| guzzle | `fbc5dc33a2` | MIT | 62,229 | 24 | 0 | 19 | 4 | 1 | 2 |
| sinatra | `2e3f791391` | MIT | 20,666 | 4 | 3 | 0 | 0 | 1 | 2 |
| cjson | `6d9f2443ab` | MIT | 22,609 | 4 | 3 | 0 | 0 | 1 | 2 |
| libyaml | `1ebd83d894` | MIT | 13,919 | — | 0 | 0 | 0 | 0 | 1 |
| click | `433aba86a6` | BSD-3-Clause | 25,129 | 1 | 0 | 0 | 0 | 1 | 2 |
| black | `4f53203359` | MIT | 138,762 | 13 | 8 | 0 | 4 | 1 | 2 |
| bottle | `4bf4816ab2` | MIT | 7,761 | 4 | 3 | 0 | 0 | 1 | 2 |
| moment | `c2a703a4d8` | MIT | 165,425 | 1 | 0 | 0 | 0 | 1 | 2 |
| node-fetch | `8b3320d2a7` | MIT | 6,271 | 1 | 0 | 0 | 0 | 1 | 2 |
| koa | `87a110705c` | MIT | 9,627 | 1 | 0 | 0 | 0 | 1 | 2 |
| commons-io | `ad45beb22d` | Apache-2.0 | 122,797 | 2 | 1 | 0 | 0 | 1 | 2 |
| httpcomponents-client | `3e8ff9cfdc` | Apache-2.0 | 183,789 | 15 | 10 | 4 | 0 | 1 | 1 |
| chi | `7a71d40988` | MIT | 12,134 | 2 | 0 | 1 | 0 | 1 | 1 |
| echo | `207d69645f` | MIT | 45,818 | 2 | 0 | 1 | 0 | 1 | 1 |
| php-parser | `de4244d3d6` | BSD-3-Clause | 29,070 | 5 | 4 | 0 | 0 | 1 | 2 |
| composer | `d188823570` | MIT | 127,814 | 23 | 12 | 10 | 0 | 1 | 1 |
| libexpat | `434fc83850` | MIT | 44,231 | — | 0 | 0 | 0 | 0 | 1 |
| sds | `5347739b15` | BSD-2-Clause | 1,558 | 1 | 0 | 0 | 0 | 1 | 2 |
| resque | `27a9c9464e` | MIT | 8,719 | 2 | 0 | 1 | 0 | 1 | 2 |
| redis-rb | `a28969c0e0` | MIT | 37,530 | 3 | 1 | 1 | 0 | 1 | 1 |

Two repositories (`libyaml`, `libexpat`) produced no contract document. Opengrep returned a `PartialParsing` error whose message exceeded the schema's 2,048-character scanner-reason limit. The scan failed its own `arniko.findings/2` validation and wrote no JSON. Recorded as defect D-041 in [defects.md](defects.md). Their lines are in the denominator; their alerts are missing.

## Reachability split

| State | All findings | Excluding notices | `opengrep` SAST |
| --- | ---: | ---: | ---: |
| `reachable` | 5 | 5 | 5 |
| `unreachable` | 2 | 2 | 2 |
| `present` | 52 | 22 | 21 |
| `unknown` | 107 | 107 | 35 |
| `exploitable` | 0 | 0 | 0 |
| `not_applicable` | 0 | 0 | 0 |

`reachable` and `unreachable` are answered for 7 of 136 non-informational alerts (5.1%). 107 (78.7%) are `unknown` and 22 (16.2%) are `present`. The `unknown` reason is the graph's. 73 are files the graph did not index. 17 are repositories where no entry point the graph models was found. 17 are sinks it could not decide because unresolved call sites in reachable code lead into them. Of the 22 `present`, 11 carry a `not_modelled` note. The graph has no sink kind for the weakness at that line.

## Precision on the labelled sample

- **Sample:** all 136 non-informational alerts (a census, not a subsample; no sampling error). The 30 `agentic-security` notices are excluded. They carry no code location and say only that no agent telemetry was supplied.
- **Reviewers:** Kimi K3.1 Pro (River, reviewer A), GLM-5.3-Flash (Capy subagent, reviewer B) and DeepSeek V4.1 Flash 1214 (Capy subagent, reviewer C). DeepSeek is recorded with the `auditor` role because `arniko.annotation/1` has two reviewer slots. Blind and independent; `CODEBOOK.md` v1.1 plus `ADDENDUM.md` v1.0 for secrets and IaC alerts.
- **Adjudication:** the four alerts on which no two reviewers agreed went to a fresh Kimi K3.1 Pro thread. It had the role `adjudicator` and the round `adjudication`, and saw the three labels and the codebook.
- **Unit:** one `arniko.annotation/1` record per alert. Precision is TP / (TP + FP) with abstains excluded; intervals are Wilson 95%.

### Per reviewer

| Reviewer | TP | FP | Abstain | Abstain rate | Precision (Wilson 95% CI) |
| --- | ---: | ---: | ---: | ---: | --- |
| kimi | 22 | 105 | 9 | 6.6% | 17.3% (11.7%–24.8%) |
| glm | 15 | 120 | 1 | 0.7% | 11.1% (6.9%–17.5%) |
| deepseek | 20 | 116 | 0 | 0.0% | 14.7% (9.7%–21.6%) |

### Consensus (majority of three)

| TP | FP | Abstain | Unresolved | Precision (Wilson 95% CI) | Unanimous |
| ---: | ---: | ---: | ---: | --- | ---: |
| 16 | 115 | 1 | 4 | 12.2% (7.7%–18.9%) | 116/136 |

### Final (consensus + adjudication)

| TP | FP | Abstain | Unresolved | Precision (Wilson 95% CI) |
| ---: | ---: | ---: | ---: | --- |
| 20 | 115 | 1 | 0 | 14.8% (9.8%–21.8%) |

The adjudicator labelled all four unresolved alerts `true_positive` (CWE-502, medium confidence). Black `Grammar.load`/`Grammar.loads` and jinja `Bucket.load_bytecode`/`Bucket.bytecode_from_string` are public library APIs. They pass caller-supplied data to `pickle.load`/`marshal.load`, which CODEBOOK §2.2(1) treats as the reachability evidence. Two of the four carry the graph state `unreachable`. The graph does not model a public library method as an entry point.

### By scanner (final)

| Scanner | TP | FP | Abstain | Precision (Wilson 95% CI) |
| --- | ---: | ---: | ---: | --- |
| `arniko-secrets` | 0 | 61 | 0 | 0.0% (0.0%–5.9%) |
| `opengrep` | 16 | 46 | 1 | 25.8% (16.6%–37.9%) |
| `arniko-iac` | 4 | 8 | 0 | 33.3% (13.8%–60.9%) |

### By reachability state (final)

| State | TP | FP | Abstain | Precision (Wilson 95% CI) |
| --- | ---: | ---: | ---: | --- |
| `unknown` | 16 | 90 | 1 | 15.1% (9.5%–23.1%) |
| `present` | 2 | 20 | 0 | 9.1% (2.5%–27.8%) |
| `reachable` | 0 | 5 | 0 | 0.0% (0.0%–43.4%) |
| `unreachable` | 2 | 0 | 0 | 100.0% (34.2%–100.0%) |

Final TPs by state: `unknown` 16, `present` 2, `unreachable` 2. Final FPs by state: `unknown` 90, `present` 20, `reachable` 5.

### Agreement

| Pair | 3-class raw agreement | 3-class Cohen's κ | Binary raw agreement | Binary Cohen's κ | n (binary) |
| --- | ---: | ---: | ---: | ---: | ---: |
| kimi-glm | 86.0% | 0.535 | 91.3% | 0.654 | 127 |
| kimi-deepseek | 86.0% | 0.560 | 92.1% | 0.692 | 127 |
| glm-deepseek | 95.6% | 0.809 | 96.3% | 0.836 | 135 |

Disagreements: 20 of 136 items were not unanimous. 16 had a 2–1 majority and 4 went to adjudication. The full list is in `precision.json` (`disagreements`).

### Per-rule precision (final, rules with at least 3 alerts)

| Scanner | Rule | Total | TP | FP | Abstain | Unresolved | Precision |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `arniko-secrets` | `arniko.secret.basic-auth-url-password` | 42 | 0 | 42 | 0 | 0 | 0.0% |
| `opengrep` | `arniko.deserialization.python` | 14 | 4 | 10 | 0 | 0 | 28.6% |
| `opengrep` | `arniko.weak-crypto.php` | 11 | 1 | 10 | 0 | 0 | 9.1% |
| `opengrep` | `arniko.weak-crypto.python` | 9 | 5 | 4 | 0 | 0 | 55.6% |
| `arniko-secrets` | `arniko.secret.private-key-block` | 8 | 0 | 8 | 0 | 0 | 0.0% |
| `opengrep` | `arniko.weak-crypto.java` | 6 | 6 | 0 | 0 | 0 | 100.0% |
| `arniko-secrets` | `arniko.secret.github-token` | 6 | 0 | 6 | 0 | 0 | 0.0% |
| `opengrep` | `arniko.weak-random.java` | 5 | 0 | 4 | 1 | 0 | 0.0% |
| `opengrep` | `arniko.hardcoded-credentials.javascript` | 3 | 0 | 3 | 0 | 0 | 0.0% |
| `arniko-iac` | `ARNIKO_DOCKER_HEALTHCHECK` | 3 | 1 | 2 | 0 | 0 | 33.3% |
| `arniko-iac` | `ARNIKO_DOCKER_LAST_USER_NOT_ROOT` | 3 | 1 | 2 | 0 | 0 | 33.3% |
| `arniko-iac` | `ARNIKO_DOCKER_USER_DECLARED` | 3 | 1 | 2 | 0 | 0 | 33.3% |
| `arniko-secrets` | `arniko.secret.adyen-api-key` | 3 | 0 | 3 | 0 | 0 | 0.0% |
| `opengrep` | `arniko.path-traversal.php` | 3 | 0 | 3 | 0 | 0 | 0.0% |

## What the study found

- **The default install is quiet on current, well-maintained permissive repositories.** 166 findings over 1,630,799 non-blank lines is 0.102 alerts per 1,000 lines. Excluding the informational notices it is 0.083. SAST accounts for 63 alerts (0.039 per KLOC).
- **Reachability is mostly unanswered on real repositories.** Of 136 non-informational alerts, 5 are `reachable`, 2 `unreachable`, 22 `present` and 107 `unknown`. The graph's reachable/unreachable answer is available for 5.1% of alerts. The rest carry a reason instead of a guess.
- **Precision on the labelled sample:** final 14.8% (9.8%–21.8%). That is 20 TP, 115 FP and 1 abstain over 136 labelled alerts, with 0 unresolved. Majority-of-three before adjudication: 12.2% (7.7%–18.9%). That is 16 TP, 115 FP, 1 abstain and 4 unresolved. Per reviewer: kimi 17.3% (11.7%–24.8%); glm 11.1% (6.9%–17.5%); deepseek 14.7% (9.7%–21.6%).
- **Secrets alerts were all false positives in this corpus** (61 FP). They are test fixtures, example URLs, placeholder tokens and redacted test keys.
- **IaC alerts split 4 TP / 8 FP.** The four TPs are black's shipping `Dockerfile` (no `USER`, no `HEALTHCHECK`, `apt` install, `latest` base tag). The eight FPs are two Dockerfiles the majority judged test scaffolds. One is guzzle's root `Dockerfile` ("Simple project for testing Guzzle scripts"). The other is symfony-console's `Tests/shell-completion/Dockerfile` ("Image used to run the shell completion tests locally"). Reviewer A dissented on all eight.
- **The graph's `unreachable` is not a safe label on library code.** Two of the four adjudicated TPs (jinja `bccache.py`) carry state `unreachable`. The graph does not treat a public library method as an entry point. A public API that unpickles caller-supplied data is answered `unreachable` rather than `reachable`.
- **Defect D-041:** two C repositories failed contract validation. Opengrep's `PartialParsing` reason exceeded the schema's 2,048-character limit, so the scan exited 1 and wrote no document. Recorded in [defects.md](defects.md).
- **`agentic-security` emits one informational notice per repository** ("Insufficient Agent Telemetry Data") with no code location. It is counted in the raw finding total and excluded from the labelled sample.

## Limitations

- Labels are model-generated, not human labels. Three independent models labelled, and a fresh Kimi K3.1 Pro thread adjudicated.
- 32 repositories and 166 findings: a small sample; Wilson 95% intervals are reported.
- The scan host had no `trivy` or `trufflehog`. SCA/container and trufflehog secrets were skipped and are reported in each scan's coverage.
- Two of 32 repositories produced no document (D-041). Their lines are in the denominator and their alerts are missing.
- The corpus is permissive, modern, well-maintained repositories. It is not a random sample of all open source and likely under-represents legacy code.
- The dossier redacts credential values (`<REDACTED_...>`); secrets labels are judged from path and context.

## Reproduce

```sh
# 1. clone each repository at the commit in scan-summary.json, then scan with the default install
arniko scan --target <repo-dir> --format json -o <repo>.json

# 2. expand each reviewer's judgments into arniko.annotation/1 records
node benchmark/real-repos/scripts/expand-annotations.mjs --items benchmark/real-repos/annotation-items.jsonl \
  --judgments judgments-kimi.jsonl --reviewer-id kimi-k3.1-pro --reviewer-role reviewer_a \
  --out benchmark/real-repos/annotations-kimi.jsonl

# 3. precision, agreement, consensus and adjudication
node benchmark/real-repos/scripts/compute-precision.mjs --items benchmark/real-repos/annotation-items.jsonl \
  --kimi benchmark/real-repos/annotations-kimi.jsonl \
  --glm benchmark/real-repos/annotations-glm.jsonl \
  --deepseek benchmark/real-repos/annotations-deepseek.jsonl \
  --adjudication benchmark/real-repos/annotations-adjudication.jsonl \
  --out benchmark/real-repos/precision.json

# 4. render this page
node benchmark/real-repos/scripts/render-report.mjs
```
