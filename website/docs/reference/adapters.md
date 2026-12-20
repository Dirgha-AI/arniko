---
title: Adapters
sidebar_position: 3
---

# Adapters

Arniko does not implement the detection engines. It runs them, reads their
output, and takes responsibility for reporting what happened. The adapters
below are registered today.

Each registration states four facts about the tool: how Arniko reaches it, what
licence it carries, whether a hosted deployment may run it, and what network
profile it declares. All four live in `src/scanners/index.ts`, because the
licence gate, the network gate and the output-signal table all read them from
there.

## How an adapter reaches its tool

| Transport | Adapters | What it needs |
|---|---|---|
| `cli` | 15 | A binary on `PATH`, or a configured path |
| `http` | 8 | A service the operator runs or a provider endpoint |
| `in-process` | 8 | Nothing: the code runs inside Arniko |

A CLI adapter declares how its tool signals three outcomes: exit codes that carry
a report, where the report arrives, and what that tool's own "nothing found"
document looks like. An adapter with no such declaration does not typecheck. That
is deliberate — an adapter cannot quietly bring its own idea of what clean means.

## The registry

| Adapter | Transport | Requires | Licence | Hosted |
|---|---|---|---|---|
| `agentic-security` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `arniko-iac` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `arniko-secrets` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `bandit` | cli | `bandit` | Apache-2.0 | Yes |
| `bearer` | cli | `bearer` | Elastic-2.0 | **No** |
| `betterleaks` | cli | `betterleaks` | MIT | Yes |
| `checkov` | cli | `checkov` | Apache-2.0 | Yes |
| `codeql` | cli | `codeql` | LicenseRef-GitHub-CodeQL-Terms | **No**, opt-in |
| `custom` | in-process | An operator bundle in `.arniko/` | Apache-2.0 OR MPL-2.0 | Yes |
| `dependencies` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `deepteam` | cli | `deepteam` | Apache-2.0 | Yes |
| `dependencies` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `falco` | http | Falco events API, `http://localhost:8765` | Apache-2.0 | Yes |
| `garak` | cli | `garak` | Apache-2.0 | Yes |
| `grype` | cli | `grype` | Apache-2.0 | Yes |
| `indirect-injection` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `kics` | cli | `kics` | Apache-2.0 | Yes |
| `llm-guard` | http | `http://localhost:8000` | MIT | Yes |
| `nemoGuardrails` | http | `http://localhost:8080` | Apache-2.0 | Yes |
| `opengrep` | cli | `opengrep` | LGPL-2.1-only | Yes |
| `owasp-dependency-check` | cli | `dependency-check` | Apache-2.0 | Yes |
| `owasp-llm-top10` | http | An OpenAI-compatible endpoint | Apache-2.0 OR MPL-2.0 | Yes |
| `promptfoo` | cli | `npx` | MIT | Yes |
| `purpleLlama` | http | A model endpoint | LicenseRef-Llama-Community-License | Yes |
| `rebuff` | http | `www.rebuff.ai/api/detect` | Apache-2.0 | Yes |
| `slsa-model` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `snyk` | cli | `snyk` | Apache-2.0, plus a Snyk plan | Yes, with a plan |
| `socket` | http | `api.socket.dev/v0` | MIT | Yes |
| `tool-attestation` | in-process | — | Apache-2.0 OR MPL-2.0 | Yes |
| `trivy` | cli | `trivy` | Apache-2.0 | Yes |
| `trufflehog` | cli | `trufflehog` | AGPL-3.0 | Yes |
| `vigil` | http | `http://localhost:5000` | Apache-2.0 | Yes |

Hosted is the answer for `ARNIKO_DEPLOYMENT=hosted`. It says whether a
deployment that runs Arniko **for** a customer may run that scanner.

## Environment a scanner receives

A CLI scanner does **not** inherit the Arniko process environment. `src/scanners/env.ts`
passes only `PATH`/`HOME`/temporary-directory/locale/TLS trust values, plus the
tool-specific variables an adapter names explicitly. A database URL, API key or
cloud credential is not visible unless the table below says it is.

| Scanner | Extra variables passed |
|---|---|
| `opengrep` | `OPENGREP_RULES`, `SEMGREP_RULES`, `SEMGREP_APP_TOKEN`, `SEMGREP_SETTINGS_FILE` |
| `checkov` | `PYTHONUNBUFFERED=1`, `CHECKOV_CONFIG_FILE`, `CHECKOV_EXTERNAL_CHECKS_DIR` |
| `trivy` | `TRIVY_CACHE_DIR`, `TRIVY_SKIP_DB_UPDATE`, `TRIVY_DB_REPOSITORY`, `TRIVY_USERNAME`, `TRIVY_PASSWORD`, `TRIVY_INSECURE`, `TRIVY_TEMP_DIR`, `TRIVY_JAVA_DB_REPOSITORY`, `TRIVY_TIMEOUT`, `TRIVY_QUIET` |
| `grype` | `GRYPE_DB_CACHE_DIR`, `GRYPE_DB_AUTO_UPDATE`, `GRYPE_DB_VALIDATE_AGE`, `GRYPE_CHECK_FOR_APP_UPDATE` |
| `snyk` | `SNYK_TOKEN` |
| `codeql` | `CODEQL_HOME`, `CODEQL_JAVA_HOME`, `CODEQL_PYTHON` |
| `owasp-dependency-check` | `NVD_API_KEY` |
| `garak` | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `TOGETHER_API_KEY` |
| `promptfoo` | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `PROMPTFOO_API_KEY` |
| `deepteam` | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `DEEPTEAM_API_KEY` |
| `bandit`, `bearer`, `betterleaks`, `trufflehog` | No extra variables |

If a deployment needs another variable for a scanner, add it to that adapter's
`scannerEnv([...])` call and to this table. Do not spread `process.env` to make a
tool work: that also hands it the database URL, API keys and every unrelated
token. Proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, in either case)
are removed even when an adapter names one.

## What a scanner may reach

Every registry entry declares a network profile, and `ARNIKO_NETWORK_MODE`
sets the ceiling for a run. The check happens before an adapter starts, so a
refused scanner is reported as skipped with the mode named.

| Profile | Meaning | Examples |
|---|---|---|
| `none` | Opens no socket. Works on an isolated host | `opengrep` with the bundled rules, `bandit`, `codeql`, `checkov`, `trufflehog`, `arniko-secrets`, `dependencies` |
| `local-service` | Talks only to a service on this host, or reads a local cache | `falco`, `llm-guard`, `nemoGuardrails`, `vigil`, `owasp-llm-top10` |
| `external` | Needs the internet: advisory database, registry or model API | `trivy`, `grype`, `snyk`, `socket`, `owasp-dependency-check`, `garak`, `promptfoo`, `deepteam` |

| `ARNIKO_NETWORK_MODE` | Runs |
|---|---|
| `online` (default) | Every profile |
| `local` | `none` and `local-service` |
| `offline` | `none` only |

An unknown value is a start-up error, not a silent `online`. A registry rule
pack that is fetched at scan time is also excluded under `local`/`offline`, so
the plan does not promise coverage the run cannot have.

The mode is a policy boundary, not a sandbox: a CLI tool is still a child
process on the host's network stack. Use a network namespace or container when
egress must be blocked at the socket, and read the skipped-scanner report to
see what the mode withheld.

## Licences that carry a position

Every permissive licence needs no explanation: Arniko invokes a separate process
and links nothing. The licences that do carry a written position, because a
customer's legal review will ask.

**Elastic-2.0 (`bearer`)** forbids providing the software to third parties as a
hosted or managed service. A customer may run it on their own machines. Arniko
may not run it for them. This is the only outright exclusion.

**AGPL-3.0 (`trufflehog`)** is invoked unmodified per scan. The network clause
reaches a modified version offered as a service, which this is not. Forking it
into a hosted endpoint would need a review.

**LGPL-2.1 (`opengrep`)** runs as a separate process and links nothing, so
hosting needs no relinking. Redistributing the binary must carry the LGPL and a
source offer.

**GitHub CodeQL Terms (`codeql`)** allow analysis only of an open-source
codebase, and CI analysis only when that codebase is hosted on GitHub.com or the
operator holds GitHub Advanced Security. They also forbid making the CLI
available as a hosted solution. Arniko cannot see whether an operator holds GHAS,
so CodeQL runs only when named explicitly with `--tools`, and it is omitted from
`--all`.

**Snyk** ships an Apache-2.0 CLI, but every scan calls Snyk's service under a
plan. Running it for customers needs a plan that permits scanning on their
behalf, which Arniko cannot verify.

**Llama Community Licence (`purpleLlama`)** covers weights. Arniko ships none and
calls the endpoint the deployment configures, so hosting adds no distribution.

## One adapter whose silence proves nothing

`rebuff` reads its default endpoint, `www.rebuff.ai/api/detect`, and that name
does not resolve today. Without an `apiKey` it never calls the service at all:
it scores the input with local heuristics and reports `completed`. With a key and
an unreachable service it catches the failure, scores 0.1, and still reports
`completed`.

So a run that includes `rebuff` says nothing about that service either way. It is
the one adapter in the registry that does not separate "the service answered" from
"the service did not", and the coverage vocabulary on this site cannot describe
it. Configure `endpoint` and `apiKey` and check `arniko_get_scan` before reading
its silence as a result.

## A missing binary is not an error

An adapter whose CLI is not installed reports `skipped` with `binary_missing` and
the command it tried. It does not fail the scan, and it never returns zero
findings as if it had looked. The [coverage page](/reference/coverage) describes
the full vocabulary.

## Writing one

A new adapter is a class plus a registry entry. The class parses the tool's
report and throws on anything it cannot read. The entry declares the transport,
the licence, and the tool's output signals. `src/scanners/execution.ts` does the
rest, so a new adapter inherits the false-clean rules instead of inventing them.

The test suite drives every registered CLI adapter through an empty report, an
unparseable one, a lost report, a timeout and a signalled stop. A new adapter is
covered by the adversarial shapes as soon as it registers.
