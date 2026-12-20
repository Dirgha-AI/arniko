---
title: Configuration
sidebar_position: 5
---

# Configuration

The CLI needs no configuration. The API server reads its settings from the
environment, and every one of them has a working default except a credential in
production.

## Core

| Variable | Default | Effect |
|---|---|---|
| `ARNIKO_PORT` | `3010` | Port the server listens on |
| `NODE_ENV` | — | `production` refuses to start without a credential |
| `ARNIKO_DATABASE_URL` | — | Postgres connection string. Without it scans are held in memory |
| `ARNIKO_SCAN_CONCURRENCY` | `3` | Scanners run at a time within one scan |
| `ALLOWED_ORIGINS` | — | CORS origins for `/api/*` |
| `ARNIKO_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `ARNIKO_SHUTDOWN_TIMEOUT_MS` | `30000` | Budget for draining running scans on `SIGTERM` |
| `ARNIKO_NETWORK_MODE` | `online` | `online`, `local` or `offline`: the scanners that may run, by declared network profile |

## Credentials

| Variable | Effect |
|---|---|
| `ARNIKO_API_KEYS` | Comma-separated bearer tokens, hashed at boot. A single-tenant allowlist |
| `ARNIKO_DEV_API_KEY` | Replaces the built-in development token. Ignored in production |

Keys stored in the `arniko_api_keys` table take precedence over the allowlist.
Each allowlist key must be at least 16 characters: a shorter one can never
authenticate, so startup refuses it by name rather than answering 401 forever.

[Identity](/operations/identity) describes the model these variables feed.

## Scanners

| Variable | Effect |
|---|---|
| `ARNIKO_DEPLOYMENT` | `self-hosted` (default) or `hosted`. `hosted` applies the licence gate |
| `OPENGREP_RULES` | Comma-separated rule files or directories, used instead of the shipped pack |
| `ARNIKO_RULES_SOURCES` | Registry sets to add, by id, such as `semgrep-security-audit` or `semgrep-secrets` |
| `ARNIKO_ACCEPT_RULE_TERMS` | The ids whose terms you accept. A named set without this does not run, and the scan says so |
| `BETTERLEAKS_CONFIG` | Betterleaks or Gitleaks TOML config |

Arniko ships its own rule pack in `rules/first-party`: six classes for JavaScript,
TypeScript, Python and Java. It is on disk, so an air-gapped install scans
without reaching a registry. A registry set is copyleft and needs its terms
accepted by name, which is why naming one is not enough on its own.

A rule source that does not exist is reported `skipped` with the path named. It
is never a scan that found nothing.

## Reachability

| Variable | Effect |
|---|---|
| `ARNIKO_GRAPH` | `0` or `off` turns the graph off for every scan |
| `ARNIKO_GRAPH_INDEX` | Where the index lives, instead of `<target>/.arniko` |

## Policy

| Variable | Effect |
|---|---|
| `ARNIKO_POLICY_RULES` | Path to a rules file. A file that fails to load fails the scan with its reason |

## Verification

| Variable | Effect |
|---|---|
| `ARNIKO_VERIFY_KEEP_SCRATCH` | Keeps the sandbox scratch directory after a run, for inspection |

## Integrations

None of these are required. Each one is used only by the feature named.

| Variable | Effect |
|---|---|
| `RESEND_API_KEY` | Email alerts through Resend |
| `RESEND_FROM_EMAIL` | Sender address for those alerts |
| `SLACK_WEBHOOK_URL` | Slack alert destination |
| `SECURITY_ALERT_EMAILS` | Recipients for security alerts |
| `PD_INTEGRATION_KEY` | PagerDuty integration key |
| `LND_HOST`, `LND_PORT`, `LND_CERT`, `LND_MACAROON` | Lightning node, for the experimental billing module |

`LND_MOCK_MODE` runs the billing module without a node. Nothing in the scan path
depends on it.
