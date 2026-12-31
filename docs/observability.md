# Observability

What Arniko reports about itself while it runs: JSON logs, a Prometheus
endpoint, health and readiness, and what happens to in-flight work when the
process is asked to stop.

## Logs

One JSON object per line, written to **stderr**. Stdout stays clean because it
carries the command's own output. `arniko scan --format sarif` prints a SARIF
document there, and a log line in the middle of it is a corrupt document.

```json
{"ts":"2026-11-24T10:22:31.418Z","level":"info","service":"arniko","msg":"scan.finished","request_id":"5f0c…","user_id":"…","organisation_id":"…","scan_id":"…","status":"completed","duration_ms":5022,"scanners":3,"completed":3,"findings":4}
```

Fields every line may carry:

| Field | Meaning |
| --- | --- |
| `ts` | ISO-8601 UTC timestamp |
| `level` | `debug`, `info`, `warn`, `error` |
| `service` | always `arniko` |
| `msg` | dotted event name, e.g. `scan.finished`, `http.request`, `shutdown.started` |
| `request_id` | present on anything written while serving a request |
| `user_id`, `organisation_id` | present once the credential has been resolved |

`ARNIKO_LOG_LEVEL` (`debug`, `info`, `warn`, `error`) sets the threshold;
the default is `info`.

### Diagnostic verbosity on `arniko scan`

Three flags set how much the run prints beside its findings. They change
diagnostics only: what is scanned, how a finding is judged and the exit code are
the same at every level.

| Flag | What it adds |
| --- | --- |
| `--quiet` | Nothing but the findings. Run diagnostics, the version notice and log lines below `error` are not printed, and the exit code still carries the gate decision. A command's own result (the findings, or `--validate`'s verdict) is still printed. |
| `--verbose` | The rule ids that matched and the files that failed to parse, plus any rule source the engine could not apply. |
| `--debug` | The `--verbose` lines, per-scanner status and timing, and the coverage accounting (`seen`, `indexed`, `notAnalysed`, graph status). |

The flags are mutually exclusive; two of them on one command is a usage error
(exit 3) and nothing runs. They apply to `arniko scan` only.

### Request ids

Every request gets an id. An inbound `X-Request-Id` is kept when it is 8–128
characters of `[A-Za-z0-9.:-]`, starts alphanumeric, and contains no
credential shape; a gateway that generates one keeps it. Anything else is
replaced with a `randomUUID()`.

Underscore is deliberately refused. Every
credential Arniko issues and every provider token it recognises is told apart by
one (`arniko_sk_…`, `ghp_…`, `xoxb-…`). Refusing the character therefore rules
out "caller sent their key as a correlation id" before the id is used at all.

A request id is ours to assign. It is returned in the `X-Request-Id` response
header and attached to every line written while that request runs, including the
scanner logs. One `grep` then follows a request from the HTTP layer into the
scanner pool.

Access logs name the **route pattern** (`/api/arniko/scans/:id`), never the raw
path or the query string.

### Secrets never reach a log

Two rules, both in `src/observability/logger.ts`:

- a field whose name holds a credential — `authorization`, `apiKey`, `token`,
  `password`, `secret`, `cookie`, `credential`, … — is replaced whole with
  `[redacted]`, at the top level and inside nested objects alike;
- every string value is scanned for the shapes secrets take. The shapes are
  private key blocks, AWS access key ids, GitHub and Slack tokens, Arniko's own
  `arniko_sk_…` keys, Stripe live keys, Google API keys, JWTs and `Bearer`
  headers. A match in that value is replaced.

A field named `evidence` is always written as `[omitted]`: it is, by definition,
the text that matched a secret in the scanned target.

### Where a tracer would attach

There is deliberately no OpenTelemetry dependency here. The seam is
`runWithRequest` in `src/observability/context.ts`: it already carries one
request's correlation id through every async call the request makes, including
the scanner pool. Starting a span where it is entered and attaching the trace id
to the log record would give trace-to-log correlation without touching any call
site. `httpObservability` in `src/observability/http.ts` is where a server span
would begin, and `scannerWorker` in `src/orchestrator.ts` is where a child span
per scanner invocation would belong.

## Metrics

```http
GET /metrics
```

Prometheus text format (`text/plain; version=0.0.4`), no client library.
Declared in `src/observability/instruments.ts`.

**Access follows the auth configuration, on the same port.**

- An install with **no auth configured** reads `/metrics` without a token, like
  `/health`. That means no `ARNIKO_API_KEYS` and no database identity store,
  which is development, an air-gapped box, or a single-node trial.
- An install that has auth on, **either way it is configured**, requires the same
  `Authorization: Bearer …` credential as `/api/*` and answers `401` with
  `WWW-Authenticate` otherwise. That covers `ARNIKO_API_KEYS` and a
  database-backed key store (`arniko_api_keys`) with the allowlist unset. An
  install issuing keys from a database has auth on, and its metrics should not be
  the one open door on the port.

Either way a scraper needs no second listener:

```yaml
scrape_configs:
  - job_name: arniko
    authorization:
      credentials_file: /etc/arniko/metrics-token
    static_configs:
      - targets: ['arniko:3010']
```

`/health` and `/ready` stay unauthenticated in both modes: a container runtime
probes them without a credential, and neither carries anything beyond the
service's own state.

| Metric | Type | Labels |
| --- | --- | --- |
| `arniko_http_requests_total` | counter | `method`, `route`, `status` |
| `arniko_http_request_duration_seconds` | histogram | `method`, `route` |
| `arniko_scans_started_total` | counter | — |
| `arniko_scans_finished_total` | counter | `status` (`completed`, `failed`) |
| `arniko_scan_duration_seconds` | histogram | — |
| `arniko_scans_active` | gauge | — |
| `arniko_scan_queue_depth` | gauge | — |
| `arniko_scanners_running` | gauge | — |
| `arniko_scanner_runs_total` | counter | `scanner`, `status` |
| `arniko_scanner_duration_seconds` | histogram | `scanner` |
| `arniko_findings_total` | counter | `severity` |
| `arniko_scans_rejected_total` | counter | — |
| `arniko_shutdown_in_progress` | gauge | — |
| `arniko_scanner_available` | gauge | `scanner` |
| `arniko_process_start_time_seconds`, `arniko_process_uptime_seconds`, `arniko_process_resident_memory_bytes`, `arniko_nodejs_heap_used_bytes` | gauge | — |

**Cardinality is bounded, and that is a design constraint.** Every label value
comes from a fixed vocabulary in the code: a route pattern, one of the 25
scanner names, one of five severities, an HTTP status. No label value comes from
a request.

A metric that exceeds 64 distinct label combinations folds every
further combination into a single `other` series rather than growing without
limit. No metric is labelled by scan id, target path, finding, or user.

No finding content is ever counted or labelled; `arniko_findings_total` counts
severity, and nothing else.

## Health and readiness

```http
GET /health     # liveness + detail, 503 only when the database is unreachable
GET /ready      # 200 ready, 503 draining
```

`/health` is unauthenticated and reports:

- `status`: `ok`, `degraded` (database unreachable) or `draining`;
- `engine` / `engine_detail`: the native VEX half only when the addon actually
  loads;
- `queue`: `scans_active`, `scanners_queued`, `scanners_running`. A queue that
  keeps rising while nothing runs is a stuck scan; both numbers are here so an
  operator can tell that apart from a busy instance;
- `scanners`: how many of the 37 adapters can run on this host, with the
  per-scanner answer. A CLI scanner is probed by a PATH lookup, cached for 30
  seconds. A service-backed one reports `available: null` and the endpoint it
  needs, because whether that service answers is not this process's claim to
  make.
- `uptime_seconds`, `database`, `auth`.

Readiness is separate on purpose. A draining process answers `/ready` with 503 so
a load balancer stops sending it work. `/health` keeps answering 200 so the
container runtime does not kill the drain it just asked for.

## Graceful shutdown

`SIGTERM` and `SIGINT` start a drain. `ARNIKO_SHUTDOWN_TIMEOUT_MS` (default
30000) is the budget for stopping work: **the HTTP close and the scan drain
share it**, and the drain gets whatever the HTTP close left behind. In-flight
requests are usually short. A request still being served at SIGTERM can take up
to 10 seconds of the budget, and `shutdown.http_closed` logs `elapsed_ms` so the
share is visible.

The stages after the drain get fixed allowances on top of the budget (see below),
so give the process a little more than the budget from whatever supervises it. `terminationGracePeriodSeconds: 40` pairs comfortably
with the default 30-second budget. The sequence, one log line each:

1. `shutdown.started` — new scans are refused from here; a `POST` to start one
   answers `503` with `Retry-After`, and `/ready` answers 503.
2. `shutdown.http_closed` — the listener stops accepting connections; requests
   already being served finish, up to 10 seconds.
3. `shutdown.drained` or `shutdown.drain_timeout` — in-flight scans are waited
   for. On timeout, whatever is still running is recorded as `failed` with an
   `interrupted: …` reason rather than left `running`, and the line names how
   many were cut off.
4. `shutdown.resource_closed` — the database pools and the health probe's pool
   are ended.
5. `shutdown.complete` — exit code 0 when everything drained, 1 when a scan had
   to be abandoned.

**Every await has a deadline of its own. The HTTP close and the drain are the
two stages that share the budget:** the close takes at most 10 seconds of it,
then the drain gets what is left. The stages after the drain are outside it: the
interruption gets a fixed 2 seconds and each resource closer a fixed 5.

Those stages sit outside it because on a drain timeout nothing is left of the
budget, and a zero-length deadline loses to the first database write. The interrupted
count would then report zero and `pool.end()` would never be awaited. The hard
stop is the only deadline measured against the whole sequence: `timeout + 2s + 5s
× closers + 1s`, which is 38 seconds for the default budget and the single
dependency closer.

The interruption is one `UPDATE … WHERE id IN (…) AND status = 'running'`, so it
is one round trip however many scans were in flight. A per-scan loop against a
slow database would overrun the floor and leave the last rows `running`. That is
the outcome this whole path exists to prevent.

A database query waiting on a lock still cannot hold SIGTERM open. Each overrun
logs `shutdown.interrupt_timeout`, `shutdown.resource_close_timeout` or
`shutdown.hard_timeout`.

A second signal stops the process at once with exit code 1 and logs
`shutdown.forced`. That is the escape hatch for a drain that will not finish.
It is handled explicitly rather than left to the default action. A one-shot
listener is removed as it runs, so a repeat delivery would kill the process
before the first stage had written its line.

`pnpm start` and `arniko dashboard` both install this handler. An embedder that
serves `app.fetch` itself can call `attachGracefulShutdown(server)` from
`src/server.ts` to get the same behaviour.
