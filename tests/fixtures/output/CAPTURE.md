# Captured scanner output

Every file under `tests/fixtures/output/<tool>/` is the real output of a real
scanner binary run against a planted-vulnerability tree in this repository.
`scripts/capture-scanner-fixtures.mjs` regenerates all of it; `versions.json` in
this directory records the binary versions that produced the current files.

Run it after upgrading a scanner, then re-read the expected numbers in
`tests/scanners/parsers.test.ts` against the new capture:

```bash
node scripts/capture-scanner-fixtures.mjs            # capture whatever is installed
node scripts/capture-scanner-fixtures.mjs --require-all
```

## Targets

- `tests/fixtures/scan` — code: a hardcoded AWS key pair and a Stripe key
  (`app/config.ts`, `app/billing.env`), `pickle.loads` / `eval` / `shell=True` /
  string-built SQL (`app/vulnerable.py`), a `:latest` root Dockerfile, a
  public-read S3 bucket and port 22 open to the world (`deploy/main.tf`), and a
  placeholder private key (`deploy/example_key.pem`).
- `tests/fixtures/scan-deps` — a `package.json` and `package-lock.json` pinning
  `lodash@4.17.15` and `minimist@1.2.0`, for the dependency scanner.

Every credential is fake and format-valid. Nothing here is a live secret.

## Commands

These are the arguments in the script, which are the arguments the adapters
themselves use, so a capture exercises the same code path as the product.

```bash
# tests/fixtures/output/opengrep/
opengrep scan --config p/python --config p/secrets --json --no-git-ignore --quiet <copy of scan>

# tests/fixtures/output/bearer/
bearer scan tests/fixtures/scan --format json --report security --exit-code 0 \
  --quiet --hide-progress-bar --disable-version-check

# tests/fixtures/output/bandit/
bandit -r tests/fixtures/scan -f json

# tests/fixtures/output/trivy/
trivy fs --scanners misconfig,secret --format json --quiet tests/fixtures/scan

# tests/fixtures/output/betterleaks/
betterleaks detect --source tests/fixtures/scan --no-git --report-format json \
  --report-path tests/fixtures/output/betterleaks/betterleaks.json --exit-code 0 \
  --no-banner --redact

# tests/fixtures/output/trufflehog/
trufflehog filesystem tests/fixtures/scan --json --no-verification --no-update \
  --results=verified,unverified,unknown,filtered_unverified

# tests/fixtures/output/checkov/
checkov -d tests/fixtures/scan --output json --compact --soft-fail

# tests/fixtures/output/grype/
grype dir:tests/fixtures/scan-deps -o json --quiet
```

Opengrep's compiled-in default ignore list skips any path with a `tests/`
component — and so does `vendor/` — so its capture runs against a
byte-identical copy of the tree outside the repository; the copy's path is
rewritten back, and the `scanned` list shows all seven files were read. Run
against the tree in place, the same command produces an empty `results` array
and an empty `scanned` list, which is why `src/scanners/opengrep.ts` reports a
run that read no files as `skipped` rather than as a clean scan.

## What is normalised, and why

A capture is not byte-identical to the terminal for four reasons, all of which
carry no parsing signal and would otherwise make every re-capture produce a
large, meaningless diff:

1. **Checkout path** — an absolute path to this machine is replaced by `.`.
2. **Timestamps** — ISO-8601 instants become `<timestamp>` (trivy `CreatedAt`,
   bandit `generated_at`, grype database metadata, trufflehog log lines).
3. **Per-run UUIDs** — become `<uuid>` (trivy `ReportID`).
4. **Ordering produced from unordered collections** — opengrep results, bearer
   findings, betterleaks findings, checkov checks and checkov's `evaluated_keys` are sorted, because
   the tools emit them in map-iteration order. Findngs, severities, paths and
   lines are untouched; only the sequence within a document is fixed.

Two consecutive runs of the script now produce byte-identical files.

## What is NOT here

Anything that needs an account, a live model, a kernel probe or a large download
has no capture. Those adapters are tested against documented output shapes under
`tests/fixtures/documentation/`, and their tests say `shape-only` in the name so
they are never mistaken for this: garak (needs an LLM endpoint), deepteam (needs
an LLM endpoint), promptfoo (needs a provider), codeql (needs a database build
per language), snyk and socket (need accounts), falco (needs a daemon with eBPF),
owasp dependency-check (needs an NVD API key and a multi-GB database), llm-guard,
nemo guardrails, rebuff and vigil (need a hosted service or model).
