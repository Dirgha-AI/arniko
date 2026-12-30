# `src/secrets/` — the credential pack and its probes

## Purpose

Arniko's own secret detection, in process, with no binary and no network by
default. `pack.ts` loads and compiles `rules/secrets/arniko-secrets.yml`.
`toml.ts` and `tomlRules.ts` load a compatible TOML pack clean-room.
`detect.ts` runs a pack over a tree. `history.ts` and `addedLines.ts` read
committed blobs and added diff lines. `baseline.ts` diffs findings by credential
fingerprint. `validate.ts` asks a provider whether a value is live, and
`index.ts` turns the result into a `ScanResult`.

## Invariants

- **Untrusted keys and URLs do not reach the prototype or git options.** The
  TOML subset parser uses null-prototype tables and refuses `__proto__`,
  `constructor` and `prototype` keys. A remote clone passes `--` before the
  URL and refuses a URL that starts with a dash.
- **The pack is data, and a pack that cannot be read fails the run.** No rule
  degrades to "no rules": a scan with no rules reports a clean tree it never
  checked, which is the false-clean class this repository keeps paying for.
- **The credential never leaves the process unredacted.** `redact()` is the only
  form that reaches evidence, a finding or a log.
- **A validation request goes to a fixed endpoint in `PROBE_ENDPOINTS`, over
  https, with the credential in a header.** No endpoint is built from a finding,
  no redirect is followed, and a provider that authenticates through the URL path
  is not probed at all.
- **`unknown` is not `invalid`.** A 429, a 5xx, a redirect or an exhausted budget
  is a fact about the probe. Reporting it as a dead key would invent one.
- **A declared pair is reported once.** A rule with `components` and no partner
  is dropped: half a credential is a shape, and claiming it is a live secret says
  more than the file does.
- **Every suppression carries a reason.** A denylist entry without `reason` is a
  pack that will not compile.
- **Every rule answers whether its provider can be asked.** Exactly one of
  `validate:` (a probe this build runs) and `needsValidation:` (the mechanism
  that blocks one). A rule that declares neither, or both, fails the load. A
  credentialed scan marks the unaskable findings `needs_validation`, so a missing
  verdict never reads as a clean one.
- **One value is one finding.** When two rules explain the same string in one
  file, severity decides which survives and a tie goes to the rule with more
  keyword gates. Suppressed entries never compete, because letting one win would
  delete the clean finding on that value.
- **A baseline matches a credential, not a location.** Its fingerprint includes a
  hash of the value, so a changed secret at the same line is new. It stores only
  a masked preview and the fingerprint, never the raw value.
- **A compatible TOML pack is validated before it runs.** A malformed rule or
  allowlist throws; it never degrades to an empty rule set.
- **A pairing rule carries a denylisted example.** Two adjacent pairs must keep
  their own secret, and a denylisted example head must never absorb the live
  secret beside it. `tests/secrets/coverage.test.ts` fails when a pairing rule
  arrives without both.

## Tests

```bash
pnpm vitest run tests/secrets tests/benchmark/shipped-packs.test.ts
```

- `tests/secrets/pack.test.ts` covers the pack's own contract (version header,
  dangling components, unexplained suppressions), detection, the denylist, the
  probe guarantees and the scanner's failure mode.
- `tests/benchmark/shipped-packs.test.ts` runs every rule against its
  `vulnerable/`, `safe/` and `negative/` fixture under
  `benchmark/rules/fixtures/arniko-secrets/`, and fails when one is missing.
- `tests/secrets/coverage.test.ts` holds the pack's shape and the pair rules.
- `tests/secrets/validation.test.ts` answers every probe through an injected
  transport, so a verdict is tested with no network and no live credential.
- `tests/secrets/toml-rules.test.ts` covers the compatible TOML loader and its
  committed fixture. `tests/secrets/baseline.test.ts` covers fingerprint
  baselines and stale entries. `tests/secrets/added-lines.test.ts` covers the
  fixture repository history mode. `tests/secrets/redaction.test.ts` asserts the
  raw value is absent from findings, results, baselines, contract and SARIF.
- `tests/secrets/trufflehog-adapter.test.ts` covers the optional external
  adapter's absence and redaction with a stub binary.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a publishable key
reported as a leak, or a live key reported as a string.

## Never

- Never add a rule without the three fixtures beside it.
- Never put a credential in a URL, a query string or an environment-configured
  proxy, and never follow a redirect during a probe.
- Never log, print or return a credential, including inside an error message
  taken from a provider.
- Never widen a rule to make one corpus case fire; widen the library model and
  say which model it now covers.
