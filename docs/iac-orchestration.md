# IaC and container scanning through external tools

Arniko has its own IaC engine (`arniko-iac`) and also runs the external scanners
an operator already trusts: Trivy for images and config, Checkov and KICS for
IaC. The adapters live in `src/scanners/`, and the registry in
`src/scanners/index.ts` lists every tool with its licence.

## One outcome per scanner, never a silent skip

Each adapter reports `completed`, `skipped` or `failed`. A missing binary is
`skipped` with a reason that names the binary and the probe that looked for it.
It is never a completed run with no findings.

A tool that ran but wrote an unreadable report is `failed` with a `failureKind`
of `parse_error`, `timeout`, `exit_nonzero` or `crash`. KICS also states how
many files it could not scan and how many queries it could not execute. Those
counts turn a partial run into a failure rather than a clean one.

## What each adapter reads

| Adapter | Target | Native invocation | What it maps |
|---|---|---|---|
| `trivy` | container image, filesystem, config | `trivy image` or `trivy fs --scanners vuln,secret,misconfig --format json` | vulnerabilities, secrets, misconfigurations |
| `checkov` | IaC directory | `checkov -d <path> --output json --compact --soft-fail` | failed checks per framework |
| `kics` | IaC directory | `kics scan -p <path> --report-formats json --output-name results -o <dir>` | one finding per query and file |

Severity is normalised once, in `src/scanners/contract.ts`. Trivy's `CRITICAL`,
Checkov's `HIGH` and KICS's `TRACE` all land on the same five-level scale, and
the tool's raw metadata stays on the finding.

Every finding id is built from the rule and the place, never from a random
value. Two runs of the same tree produce the same ids.

## Timeout and output bounds

Every CLI run goes through `src/scanners/execution.ts`, which spawns without a
shell and enforces a deadline. Trivy, Checkov and KICS accept `timeoutMs` in
their config, and the default is five minutes.

KICS writes its JSON to a file, so its adapter also refuses a report larger than
64 MiB (`maxReportBytes`). The contract clamps long messages before they reach
the document.

## Fixtures and the parity test

`tests/fixtures/iac-parity/` holds a vulnerable Dockerfile, a privileged
Kubernetes deployment and a public S3 bucket. It also holds one hand-written
native document per scanner. They are not captures, and no scanner binary is
needed.

`tests/scanners/iac-parity.test.ts` re-derives the failing-result count from
each native document and asserts the adapter produces exactly that many
findings. It also checks severity normalisation, stable dedup keys, the
absent-binary skip, malformed output and the timeout.

```bash
pnpm vitest run tests/scanners/iac-parity.test.ts
```
