# Scan metrics

Metrics are optional operational telemetry, not part of a findings document. They
are **off by default**. Enable them for a scan with `--metrics on`, or choose an
automatic policy with `--metrics auto`. `auto` enables delivery only for registry
rules with `ARNIKO_REGISTRY_AUTHENTICATED=1`, which explicitly confirms that the
operator authenticated to that registry. This CLI has no hosted login flow and
does not infer registry authentication from an unrelated API key. Local and
inline rule plans do not enable automatic delivery without that connected
context. The compatibility variable also accepts `1`/`0`, `true`/`false`,
`yes`/`no` and `always`/`never` (mapped to on/off).

Explicit selectors are `--metrics auto`, `--metrics on` and `--metrics off`.
Bare `--metrics` means `auto` and consumes only a following selector, never a
positional target: `arniko scan --metrics ./src` scans `./src`. An attached
`--metrics=<value>` must be one of those three selectors; an invalid attached
value is a usage error before a scanner starts. An explicit selector takes
precedence over `ARNIKO_METRICS` and the compatibility environment spelling.
The setting
controls this metrics POST only. It does not disable another operation's declared
network access, such as a registry fetch or an explicitly requested credential
check. `on` still requires an endpoint; automatic mode requires the confirmed
authenticated registry context described above.

A positional path after `scan` is the target unless an explicit `--target` was
given, no matter where an optional `--metrics` selector appears beside it.

## Destination and failure

An enabled scan sends to the HTTP or HTTPS URL in `ARNIKO_METRICS_URL`. There is
no implicit public destination. If the configured endpoint requires a separate
credential, `ARNIKO_METRICS_TOKEN` supplies its Bearer token; it is never put in
the URL, payload or diagnostic. Credentials embedded in the URL are refused.
A missing endpoint, an invalid URL, an unsuccessful response and a transport failure mean no
metrics were delivered. The POST has a two-second timeout and refuses redirects.
The result is a diagnostic on stderr. It never changes the findings document or
the scan's exit code, so an unavailable metrics service cannot make a scan appear
to pass or fail.

## What the `arniko.metrics/1` payload contains

- Requested registered scanner feature identifiers; unrecognized `--tools` text
  stays local. No engine type is reported: this scan configuration does not contain a requested engine selector.
- Finding, ignored-finding and reported-finding counts, plus counts by finding
  state.
- Only the count of distinct non-blank rule ids with findings; absent or
  whitespace-only ids are not rules. Rule ids and digests of those ids are excluded; a digest can confirm a predictable private rule name.
- Scanner failure and skip classes, and a count of scanner-accounting warnings.
- Targeted and parsed file counts by language only when the analysis census can
  be partitioned exactly. Otherwise `parsed` is null; absence of a per-language
  census is never reported as zero parsed files.

The payload contains no findings list, finding ids, file names, paths, repository
or git identifiers, scan target, source text, rule bodies, private rule ids or raw
scanner errors. Those remain in local-only findings and diagnostics.

Projection is lazy and inside the guarded delivery path. It cannot throw into a
completed scan; an unexpected projection error is named `projection_failed` and
leaves the already-written result and exit code unchanged. `scan --validate`
does not read the telemetry environment. Delivery happens only at the normal
end of a scan result; earlier input-validation or input-load failures send no
metrics.

`src/cli/metrics.ts` constructs this allowlisted shape and owns the transport.
`tests/cli-metrics.test.ts` tests defaults, selectors, malformed settings,
privacy, partial accounting, mocked transport failures and the built CLI against
an operator-started loopback receiver. No test uses a live hosted service.
