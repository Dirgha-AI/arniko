# Arniko v0.4.1 — release notes

Arniko 0.4.1 is a patch release. It carries the SAL-241 audit hardening and the scanner logic fixes merged after 0.4.0.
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

## What is in 0.4.1

- **Scanner logic (SANC-605).** `RebuffScanner` returns the per-check heuristic, canary and vector findings beside the aggregate score; `ToolAttestationScanner` hashes the same `{name, description, parameters}` payload as the public `computeToolHash`; `SIGNALS.codeql.empty` reads `results` inside each SARIF run; and `PurpleLlamaScanner` treats an empty model answer as an error instead of scoring the 1.0 default.
- **Secret validation.** Responses are read at most 64 KiB, composite-match components and their URL/base64/Basic encoded forms are scrubbed from reason texts, and an AWS 5xx or 429 is classified as a transport failure before body inspection.
- **DAST ownership verification.** Rejects localhost and private addresses (including resolved DNS), forbids redirects and non-443 ports, applies a 10-second timeout, caps the homepage body at 1 MiB, requires an exact non-empty TXT marker, and validates the authorized-targets JSON shape.
- **Untrusted input hardening.** `git clone` receives `--` before the remote URL; the TOML subset parser uses null-prototype tables and refuses `__proto__`, `constructor` and `prototype`; `escapeJs` escapes CR, U+2028 and U+2029; Snyk monitoring, container and IaC scans pass arguments through `execFile` with no shell; TruffleHog recognizes Docker only from an explicit `docker://` prefix and masks detected secrets; Vigil and PurpleLlama bound every fetch with a timeout.
- **Licence.** Dirgha Scan (Arniko) is licensed under Apache-2.0 only. Releases already distributed keep the licence they shipped under.

## Release status

`@dirgha/arniko@0.4.1` is prepared for the next patch release; `@dirgha/arniko@0.4.0` remains published on npm until `v0.4.1` is tagged.

## Known limitations

- **Triage aid, not a gate.** Arniko cuts review noise; it does not replace review, and no finding is a compliance verdict or a certification.
- **Scanner binaries are separate.** Arniko detects the scanners on `PATH` and reports each absent one as skipped.
- **Native VEX addon.** The package builds the addon when a Rust toolchain is present. Without one, the VEX API reports the engine as unbuilt.
- **Benchmark figures.** `docs/benchmarks.md` is the index of published figures. A figure without its corpus, rule configuration, command, date and engine version is not published.
