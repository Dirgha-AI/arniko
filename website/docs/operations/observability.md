---
title: Observability
sidebar_position: 3
---

# Observability

Arniko reports on itself while it runs: JSON logs on stderr, a Prometheus
endpoint, health and readiness, and a defined drain on shutdown. There is no
OpenTelemetry dependency.

## Logs

One JSON object per line, written to stderr. Stdout carries the command's own
output, and a log line inside a SARIF document is a corrupt document, so the two
streams never mix.

```json
{"ts":"2026-11-24T10:22:31.418Z","level":"info","service":"arniko","msg":"scan.finished","request_id":"5f0c…","scan_id":"…","status":"completed","duration_ms":5022,"scanners":3,"completed":3,"findings":4}
```

| Field | Meaning |
|---|---|
| `ts` | ISO-8601 UTC timestamp |
| `level` | `debug`, `info`, `warn`, `error` |
| `service` | Always `arniko` |
| `msg` | Dotted event name: `scan.finished`, `http.request`, `shutdown.started` |
| `request_id` | Present on anything written while a request is served |
| `user_id`, `organisation_id` | Present once a credential has been resolved |

`ARNIKO_LOG_LEVEL` sets the threshold, defaulting to `info`.

## Request correlation

Every request gets an id. An inbound `X-Request-Id` is kept when it is 8 to 128
characters of `[A-Za-z0-9.:-]`, starts alphanumeric, and holds no credential
shape. Anything else is replaced with a fresh UUID. The underscore is refused on
purpose: every credential Arniko issues carries one, so refusing the character
rules out a caller sending their key as a correlation id.

The id is returned in the response header and attached to every line written
while that request runs, including the scanner logs. One `grep` follows a request
from the HTTP layer into the scanner pool.

Access logs name the route pattern, `/api/arniko/scans/:id`, never the raw path
or the query string.

## Secrets never reach a log

A field whose name holds a credential — `authorization`, `apiKey`, `token`,
`password`, `secret`, `cookie` — is replaced whole with `[redacted]`, at the top
level and inside nested objects.

Every string value is then scanned for the shapes secrets take. These are private
key blocks, AWS access key ids, GitHub and Slack tokens, Arniko's own keys, Stripe
live keys, Google API keys, JWTs and `Bearer` headers. A match is replaced.

A field named `evidence` is always written as `[omitted]`, because it holds the
code that produced a finding.

## Metrics

```http
GET /metrics
```

Prometheus text format. The metric set is scans, scanners and HTTP.

| Metric | Type | Labels |
|---|---|---|
| `arniko_http_requests_total` | counter | `method`, `route`, `status` |
| `arniko_http_request_duration_seconds` | histogram | `method`, `route` |
| `arniko_scans_started_total` | counter | — |
| `arniko_scans_finished_total` | counter | `status` |
| `arniko_scan_duration_seconds` | histogram | — |
| `arniko_scans_active` | gauge | — |
| `arniko_scan_queue_depth` | gauge | — |
| `arniko_scanners_running` | gauge | — |
| `arniko_scanner_runs_total` | counter | `scanner`, `status` |
| `arniko_scanner_skipped_total` | counter | `scanner`, `reason` |
| `arniko_scanner_duration_seconds` | histogram | `scanner` |
| `arniko_findings_total` | counter | `severity` |
| `arniko_scans_rejected_total` | counter | — |
| `arniko_scanner_available` | gauge | `scanner` |
| `arniko_shutdown_in_progress` | gauge | — |

Process gauges cover start time, uptime, resident memory and heap used.

`/metrics` needs a bearer token when `ARNIKO_API_KEYS` is set. The switch is the
allowlist and not "is a database configured", because that is what an operator
sets to mean "this process is authenticated". An install with no keys reads
metrics without a token, like `/health`.

## Health

```http
GET /health
```

Unauthenticated. It reports the engine this process actually loaded, which
adapters can run on this host, database health, and queue depth.

`engine` reads `typescript+lokahi-wasm`, or
`typescript+rust-dtrack-rs@0.2.0+lokahi-wasm` when the native addon is present.
`engine_detail` carries the reason when it is missing.

`queue` reports `scans_active`, `scanners_queued` and `scanners_running`. A busy
server and a stuck scan look different in those three numbers.

The endpoint answers 503 when the database is unreachable or when a table this
build queries is missing.

## Shutdown

`SIGTERM` runs five logged steps.

1. `shutdown.started`: new scans are refused.
2. `shutdown.http_closed`: the listener stops accepting connections.
3. `shutdown.drained` or `shutdown.drain_timeout`: in-flight scans finish or the
   budget expires.
4. `shutdown.resource_closed`: the database pools close.
5. `shutdown.complete`: exit 0 when everything drained, 1 when a scan was
   abandoned.

The budget is `ARNIKO_SHUTDOWN_TIMEOUT_MS`, defaulting to 30 seconds. `/ready`
answers 503 for the whole drain, so a load balancer stops sending work before the
process stops taking it.

## Where a tracer would attach

`runWithRequest` in `src/observability/context.ts` carries the request's
correlation id through every async call it makes, including the scanner pool.
That is the one place an OpenTelemetry span would need to be opened.
