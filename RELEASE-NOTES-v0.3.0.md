# Arniko v0.3.0 — release notes

Arniko 0.3.0 is the first release prepared for npm publication as `@dirgha/arniko` (command `arniko`).
It is a triage aid, not a gate: it cuts review noise and states what it did and did not examine.
No finding is a compliance verdict, and no benchmark figure is a pass/fail gate.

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
- **Coverage-honest scanning.** Missing or failed scanners are reported as not run, never as a clean result.
- **Reachability sprint.** The graph now resolves PHP declared types, interface and implementer bindings, constructors, scoped value targets, library locals, call-site parameter narrowing, C function-pointer fields and Python chain heads. Test and fixture paths are excluded by default as `not_applicable`, with `--include-tests` to judge them. The noisiest first-party rules were tightened or pruned.
- **CWE-327 crypto-role filter.** `src/triage/cryptoRole.ts` reads the source around a weak-crypto alert and classifies its role. It suppresses only non-security roles: cache filename, content-change checksum, MIME boundary, URL identifier, content ID, lookup key, query hash, keyed HMAC, WebSocket Accept and SAML artifact handle. Security roles and undecided contexts stay reported. The JavaScript weak-crypto hash rule is restored behind the filter, without keyed HMAC patterns.
- **Secrets allowlists.** `arniko-secrets` 2.3.0 adds per-rule allowlists for placeholder URL passwords and test, fixture, example and documentation paths.
- **First-party rule precision.** Hardcoded-credentials rules require a secret-shaped literal. The Python deserialization and JavaScript SQL-injection and command-injection rules require the receivers they name.
- **Publish gate.** `prepublishOnly` runs the gate, and `.github/workflows/publish.yml` publishes a `v*` tag with npm OIDC provenance.

## What the numbers say

These figures are a triage aid, not a gate. Each carries its corpus and rule configuration; the full index with commands, dates and engine versions is [`docs/benchmarks.md`](docs/benchmarks.md).

- **OWASP Python 0.1, pinned `semgrep-rules` baseline (opt-in, not bundled):** 15.7% TPR at 9.4% FPR, CWE-matched. This measures somebody else's rules, not the default install.
- **OWASP Java 1.2, default install (`arniko-core`, `arniko-python-web`, `arniko-java-web`):** 61.3% TPR at 8.5% FPR, CWE-matched.
- **OWASP Java 1.2, pinned `semgrep-rules` (opt-in):** 84.6% TPR, CWE-matched. Its false-positive rate is withheld pending a maintainer ruling.
- **OWASP Java 1.2, crypto pack (`semgrep-rules-with-benchmark-crypto-fast`, opt-in):** 90.1% TPR at 38.6% FPR, CWE-matched. A triage aid, not a gate.
- **Real-repository study, default install on 32 public repositories:** 14.8% precision (20 TP, 115 FP, 1 abstain over 136 alerts; Wilson 95% CI 9.8–21.8%). This is the pre-sprint baseline.
- **After the reachability sprint and rule tightening (PR #66), same 32-repository study:** 64 alerts, 51 judged (20 TP, 30 FP, 1 abstain), precision 40.0%. Reachability resolved for 35.3% of the kept alerts, up from 5.1%. On the 101-repository fleet corpus, false positives fell from 4,435 to 1,002 (−77.4%).
- **CWE-327 crypto-role filter (PR #67):** on a 220-site clean silver set (3-pass Kimi consensus), the 29 decisive CWE-327 sites kept 14/14 true positives and suppressed 15/15 false positives. On the 40-site pilot's 17 decisive CWE-327 sites it kept 6/7 true positives and suppressed 10/10 false positives. On the combined 136 decisive sites (53 TP / 83 FP), false-positive elimination at 90% recall rose from 51.8% to 74.7%, and recall rose from 90.6% to 92.5%.
- **Fleet coverage:** on the 101-repository fleet scan (5,121 deduped findings), 88.7% of findings were adjudicated by the deterministic layer or the model sample. The remaining 579 stayed unresolved and are reported as such.

## Release status

`@dirgha/arniko@0.3.0` is published on npm: https://www.npmjs.com/package/@dirgha/arniko/v/0.3.0
The release tarball is `dirgha-arniko-0.3.0.tgz` (2,893,893 bytes, 1,391 files), sha256 `0b313bfa8c5ec13f0a5d58704adee7faeaec5d90b82fb966e40a364de05bbcd3` — the digest in `SHA256SUMS` and the tarball the npm registry serves.
The release checks passed on the tag, with the independent verifier sign-off recorded in `src/modules/arniko/artifact.ts` (in the Dirgha repository) and the maintainer's approval.

## Known limitations

- **Triage aid, not a gate.** Arniko cuts review noise; it does not replace review, and no finding is a compliance verdict or a certification.
- **Dependency findings are a separate command.** `arniko deps update` and `arniko deps scan` provide offline package-vulnerability matching. The default `arniko scan` does not report dependency (SCA) findings.
- **Compliance mapping is evidence, not certification.** A `met` clause means this run produced the evidence and found no open finding. It is not an audit opinion or a declaration of conformity.
- **Scanner binaries are separate.** Arniko detects the scanners on `PATH` and reports each absent one as skipped.
- **Native VEX addon.** The package builds the addon when a Rust toolchain is present. Without one, the VEX API reports the engine as unbuilt.
- **Benchmark figures.** `docs/benchmarks.md` is the index of published figures. A figure without its corpus, rule configuration, command, date and engine version is not published.
