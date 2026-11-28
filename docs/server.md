# Server mode

`arniko dashboard --port 3010` starts a long-running HTTP server. It accepts scan requests, keeps a history, and serves the same `arniko.findings/2` document the CLI writes.

## Endpoints

| Method and path | What it answers |
|---|---|
| `POST /api/arniko/scans` | Starts a scan and returns its id. |
| `GET /api/arniko/scans` | The caller's scan history, newest first, one page at a time. |
| `GET /api/arniko/scans/:id` | One scan: status, timing, per-scanner reports, error. |
| `GET /api/arniko/scans/:id/findings` | Findings with a severity tally. |
| `GET /api/arniko/scans/:id/contract` | The full contract document. |
| `GET /api/arniko/scans/:id/sarif` | SARIF 2.1.0. |
| `GET /health` | Liveness, scanner availability, and where history lives. |
| `GET /schema/findings/2.json` | The JSON Schema a consumer validates against. |
| `GET /ui` | The scan list, as an HTML page. |
| `GET /ui/scans/:id` | One scan: coverage, scanners, findings and the evidence behind each state. |

Every route under `/api` requires a bearer token. The token identifies the person and the organisation. A scan filed into one organisation is not readable from another, and a cross-tenant read answers 404.

The two `/ui` pages authenticate with the same key, held in a cookie after a form sign-in, because a browser cannot send a bearer token. `docs/dashboard.md` describes what they show.

## The contract document

`GET /api/arniko/scans/:id/contract` returns an `arniko.findings/2` document. The normaliser in `src/contract/normalise.ts` builds it, so it validates against the same schema and carries the same fields as `arniko scan --format json`.

One limit, stated inside the document. The scan recorded its reachability answer but not the call path a `reachable` state has to carry, so this route cannot replay the analysis. Every finding with a code location resolves `unknown`, supported by an `unanalysed` citation that names the route holding the recorded answer. A finding with no location is `present`, because no code path was ever the question.

`coverage.analysis` is the file census the scan wrote when it finished. A scan whose record carries none answers null, which the schema defines as a document built without a tree to walk.

`GET /api/arniko/scans/:id/findings` is the surface that reports the analysis's own per-finding state.

A scan that has not finished reports `"status": "running"`. A scan that failed reports `"status": "failed"` with its error. Neither reports `completed`, because a consumer reading `completed` would treat an unfinished scan as a result.

## History

`GET /api/arniko/scans` returns one page of scans for the caller's organisation.

```
GET /api/arniko/scans?limit=20&status=failed&cursor=<nextCursor>
```

`limit` is 1 to 100 and defaults to 20. `status` takes `pending`, `running`, `completed` or `failed`. Paging is keyset: pass the `nextCursor` from the previous page. A cursor the server did not issue answers 400, so a mistyped cursor never silently restarts at page one.

Each row carries the fields a reader needs to tell three things apart.

- `findings` holds counts by severity. It is null for a scan that has not finished and null for a scan that analysed nothing.
- `nothingAnalysed` is true when no scanner completed. This is the row that would otherwise read as a clean scan with zero findings.
- `error` carries the reason a failed scan has no result.
- `census` is the scan's own coverage record. `line` is the coverage sentence, and
`files` is the file census or the reason there is none. `scanners.incomplete` names
each scanner that did not finish. `findings.byState` counts every finding by the
state the scan recorded for it. `docs/dashboard.md` describes it.

A client that renders a null `findings` as zero reverses the one rule this product holds to. Render it as unknown.

## Where history lives

`GET /health` reports a `history` object.

```json
{ "backend": "memory", "durable": false, "reason": "ARNIKO_DATABASE_URL is not set, so scans live in this process and do not survive a restart" }
```

Without `ARNIKO_DATABASE_URL` the server keeps scans in memory. That is the quick-start deployment. A restart loses every scan, and `/health` says so before anyone depends on it.

With a reachable database the backend is `postgres` and `durable` is true. With a configured database that cannot be reached, `/health` answers 503 and `durable` is false.

## Graceful shutdown

On `SIGTERM` or `SIGINT` the server stops accepting scans, waits for the ones in flight, marks any that do not finish as `failed` with an interruption reason, and exits. A scan marked running when the database was last written is never left running forever.
