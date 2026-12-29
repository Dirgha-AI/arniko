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

`--metrics off` takes precedence over `ARNIKO_METRICS` and the compatibility
environment spelling. Values are `auto`, `on` and `off`; anything else is a usage error. The setting
controls this metrics POST only. It does not disable another operation's declared
network access, such as a registry fetch or an explicitly requested credential
check. `on` still requires an endpoint; automatic mode requires the confirmed
authenticated registry context described above.

## Destination and failure

An enabled scan sends to the HTTP or HTTPS URL in `ARNIKO_METRICS_URL`. There is
no implicit public destination. A missing endpoint, an invalid URL, credentials
embedded in the URL, an unsuccessful response and a transport failure mean no
metrics were delivered. The POST has a two-second timeout and refuses redirects.
The result is a diagnostic on stderr. It never changes the findings document or
the scan's exit code, so an unavailable metrics service cannot make a scan appear
to pass or fail.

## What the `arniko.metrics/1` payload contains

- Requested scanner feature identifiers and the requested engine type.
- Finding, ignored-finding and reported-finding counts, plus counts by finding
  state.
- SHA-256 hashes of the distinct rule ids with findings, sorted by digest.
- Scanner failure and skip classes, and a count of scanner-accounting warnings.
- Targeted and parsed file counts by language only when the analysis census can
  be partitioned exactly. Otherwise `parsed` is null; absence of a per-language
  census is never reported as zero parsed files.

The payload contains no findings list, finding ids, file names, paths, repository
or git identifiers, scan target, source text, rule bodies, private rule ids or raw
scanner errors. Those remain in local-only findings and diagnostics. Hashes are
identifiers derived from rule ids, not anonymisation guarantees for a public
rule id catalogue.

`src/cli/metrics.ts` constructs this allowlisted shape and owns the transport.
`tests/cli-metrics.test.ts` tests defaults, selectors, malformed settings,
privacy, partial accounting, mocked transport failures and the built CLI against
an operator-started loopback receiver. No test uses a live hosted service.
