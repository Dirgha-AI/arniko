---
title: HTTP API
sidebar_position: 7
---

# HTTP API

`arniko dashboard` serves the API. It is a Hono app on `ARNIKO_PORT`, defaulting
to 3010. Every `/api/*` request needs a bearer token, and no header other than
`Authorization` is trusted.

## Start a scan

```http
POST /api/arniko/scans
Authorization: Bearer arniko_sk_…
Content-Type: application/json

{
  "targetType": "repo",
  "targetId": "/path/to/repo",
  "tools": ["opengrep", "betterleaks", "trivy"],
  "projectId": "platform"
}
```

`targetType` is one of `repo`, `container`, `llm`, `api` or `iac`. `tools` is
optional and defaults to the same set the CLI uses. `projectId` defaults to the
key's project.

The scan runs asynchronously. The response carries the scan id, its status, the
tools and the organisation and project it landed in. A caller whose role is
`viewer` gets 403.

## Read scans

| Route | Returns |
|---|---|
| `GET /api/arniko/scans?limit=&status=&cursor=` | One page of the organisation's history, newest first. `findings` is null for a scan that failed or analysed nothing |
| `GET /api/arniko/scans/:id` | Status and per-scanner outcomes |
| `GET /api/arniko/scans/:id/contract` | The `arniko.findings/2` document, the same one the CLI writes |
| `GET /api/arniko/scans/:id/findings` | Findings, with severity and tool summaries |
| `GET /api/arniko/scans/:id/sarif` | SARIF 2.1.0 |
| `GET /api/arniko/scans/posture` | Aggregate posture for the organisation |
| `GET /api/arniko/scans/coverage` | Registered scanners |

A scan in another organisation is answered 404, never 403. The existence of
another tenant's scan is not something this API discloses.

## Dashboard

These routes read `arniko_scans`, `arniko_findings`, `arniko_shield_events`,
`arniko_risk_scores` and `arniko_audit_log`. A figure they could not read is
`null` with a reason beside it, never a zero and never a default.

| Route | Returns |
|---|---|
| `GET /api/arniko/dashboard/overview` | Counts from `arniko_scans` and `arniko_findings`. `blockRate` is null with a `blockRateReason` when no shield event was recorded in the 24 hours it covers |
| `GET /api/arniko/dashboard/timeline?days=7` | Daily counts over the window |
| `GET /api/arniko/dashboard/top-vulnerabilities?limit=10` | Vulnerability types with counts |
| `GET /api/arniko/dashboard/shield/summary` | Counts from `arniko_shield_events` over 24 hours. `avgLatencyMs` is always null, because no request latency is stored in the schema, and `avgLatencyReason` says so. `blockRate` is null when there was no event to divide by |
| `GET /api/arniko/dashboard/users/:userId/risk` | The stored score when `arniko_risk_scores` has a row. With no row: `status: "unknown"`, `riskScore: null`, `riskLevel: "unknown"`, no factors, and a reason. A stored score of 0 is a score |
| `POST /api/arniko/dashboard/findings/:id/resolve` | Marks a finding resolved, with an audit row. A viewer role is refused 403 |

Two more endpoints under `/api/arniko` answer `unknown`, and they say which route
does hold the data:

| Route | Answers |
|---|---|
| `GET /api/arniko/shield/metrics` | `{ "status": "unknown", "reason": …, "totalRequests": null, "blockedRequests": null, "blockRate": null }`. The counts are on `/api/arniko/dashboard/shield/summary` |
| `GET /api/arniko/risk/:userId` | `{ "status": "unknown", "reason": …, "overall": null, "components": null, "trend": null }`. A stored score is on `/api/arniko/dashboard/users/:userId/risk` |

`GET /api/arniko/shield/events` returns the caller's stored shield events.

Read a null as unknown. It is the one value a dashboard cannot render as a clean
target, and that is why it is the answer here rather than a number.

## The dashboard page

| Route | Returns |
|---|---|
| `GET /ui` | The scan list as HTML: each scan's coverage line, its findings by state, and a section naming what the page cannot tell you |
| `GET /ui/scans/:id` | One scan: file census by reason, a row per scanner, and one block per finding with its state, the analysis answer behind it and the graph route |
| `POST /ui/session` | Signs a browser in with an API key, in an `HttpOnly` cookie scoped to `/ui` |
| `POST /ui/logout` | Clears that cookie |

Every form post on those pages carries a token from an `HttpOnly`,
`SameSite=Strict` cookie, so a post without it is refused with 403.

The pages are rendered by this process from the same records the API returns, so
they need no build step and no separate origin. A finding whose record carries no
state is shown as having none. A scan whose file census was never written says
so, rather than showing a denominator. `docs/dashboard.md` in the repository
describes the whole surface.

## Health and metrics

These three are unauthenticated by design.

| Route | Returns |
|---|---|
| `GET /health` | Engine, scanner availability, database health, queue depth, and whether scan history is durable. 503 when the database is unreachable or a table this build queries is missing |
| `GET /ready` | 200 when ready, 503 while draining |
| `GET /metrics` | Prometheus text format |

`/metrics` requires a bearer token when `ARNIKO_API_KEYS` is set. The rule is
deliberate. An install with no keys can read metrics, and an install that has
authentication on does not publish label vocabularies to anyone who can reach
the port.

`/health` reports the engine this process actually loaded. It reads
`typescript+lokahi-wasm`, or `typescript+rust-dtrack-rs@…+lokahi-wasm` when the
native addon is present. `engine_detail` carries the reason when the native half
is missing. The `scanners` block says which adapters can run on this host, and
`queue` reports `scans_active`, `scanners_queued` and `scanners_running`, which is
how a stuck scan is told from a busy one.

## Errors

| Status | Meaning |
|---|---|
| 400 | The request body did not match the schema. The response lists the issues |
| 401 | No usable bearer token |
| 403 | The role may not do this |
| 404 | The scan or project does not exist in this tenant |

A project named in a request that belongs to another organisation is answered as
not found, for the same reason a scan is.
