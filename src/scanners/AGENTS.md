# `src/scanners/` — adapters, execution, licensing

## Purpose

One file per external tool, one class extending `BaseScanner`, one entry in
`src/scanners/index.ts`. The directory's whole job is to turn another tool's
output, or its failure, into an `ScanResult` that says which of the three things
happened: it found something, it ran and found nothing, or it broke.

## Invariants

- **`src/scanners/execution.ts` is the only place that decides "nothing found".**
  An adapter calls `runTool` and reads its outcome; it never inspects an exit
  code or an empty string itself. Six adapters once made that decision in their
  own words and three of them read a fatal error as a clean scan.
- **Every CLI entry declares `signals` in `src/scanners/signals.ts`**: the exit
  codes that carry a report (`ran`), where the report arrives
  (`stdout` | `file` | `none`), the tool's own empty-document predicate
  (`empty`), and `emptyStream: 'clean'` only for a JSON-lines emitter that writes
  nothing when it finds nothing. A CLI entry without `signals` does not
  typecheck.
- **A scanner that cannot run is `skipped`, with a reason naming the binary and
  the version probe.** It is never `completed` with zero findings. A service
  scanner with no credential or endpoint is `skipped` with a reason naming what
  it needs.
- **One result is one finding, however many rule sources claimed it.** An
  adapter that runs its engine once per rule source — opengrep does — reports the
  same match twice when two packs ship one rule id. A result's identity is its
  tool, rule id, file, line and CWE; the source is not part of it, and every
  claimant goes in `ruleSources`. Nothing is merged across a file, a line or a
  CWE (ADR-0015, `tests/scanners/rule-claim-identity.test.ts`).
- **A parse failure is `failed`/`parse_error`, including valid JSON of the wrong
  shape.** Returning an empty list from a parser that threw is the defect this
  directory exists to prevent.
- **Severity is normalised once**, by `normaliseSeverity` in `contract.ts`, which
  maps numeric CVSS and the dozen label spellings tools use onto five levels.
- **A rule directory is expanded recursively to its rule YAMLs, never to its
  fixtures.** Opengrep loads a directory recursively, so `src/scanners/opengrep.ts`
  passes each rule YAML under a directory at any depth (nested `audit/` packs
  included) and leaves out `fixtures/` directories and `*.test.yaml`/`*.test.yml`
  test fixtures. Loading only top-level YAMLs silently drops nested upstream
  rules, and passing fixture YAML exits 7 with "Invalid YAML".
- **The native memory limit keeps its own unit and scope.** Opengrep's
  `maxMemoryMb` is its engine processing limit in MiB. It is not a total
  process cap. It accepts only a non-negative safe integer, including the
  engine's explicit zero value. Bad settings fail before the version probe.
- **The native per-rule timeout is not a total deadline.** `timeoutSeconds`
  limits one rule on one file and accepts a non-negative safe integer, including
  zero for no native per-rule clock. The separate `timeoutMs` remains an
  enforced whole-process deadline, even when it is shorter. Invalid values fail
  before the version probe rather than disabling that deadline.
- **The per-file timeout threshold stays distinct from process deadlines.**
  `timeoutThreshold` controls when the engine skips a file after rule timeouts.
  It accepts a non-negative safe integer; zero forwards the engine's disabled
  setting instead of asking the adapter to skip files. Recoverable per-file
  errors keep their findings and named errors rather than becoming success with
  an unexplained reduction in coverage.
- **Targets and paths are arguments, never shell text.** A CLI adapter passes
  caller-supplied paths, images and targets through the execution wrapper or
  `execFile` as argument arrays, with `--` before positional targets and no
  shell interpolation. Network adapters bound every `fetch` with an abort
  timeout.
- **A licence is a field on the registry entry.** A hosted deployment
  (`ARNIKO_DEPLOYMENT=hosted`) does not run a tool whose licence forbids it, and
  reports `skipped` with the licence named. A missing licence record is not
  permission. An unrecognised deployment value throws at startup.

## Hidden-Unicode heuristics

- **Hidden-Unicode, homoglyph and base64-phrase detection runs in every scan
  mode, never only under `deepScan`.** `src/scanners/hiddenUnicode.ts` flags
  Unicode tag blocks (U+E0000–U+E007F, decoded to ASCII), bidi controls
  (U+202A–U+202E, U+2066–U+2069), interlinear annotation anchors, invisible
  format controls, soft-hyphen runs and mixed-script homoglyphs inside Latin
  words. A joiner (ZWJ/ZWNJ) fires only outside emoji clusters, Indic conjuncts
  after a virama and same-script letter pairs, so Persian ZWNJ, Hindi ZWJ
  conjuncts and emoji families stay clean. Base64 fires only when a canonical,
  printable, high-enough-entropy encoding decodes to an instruction phrase.
  Gate receipts: `tests/scanners/hidden-unicode.test.ts` (200 clean samples,
  200 injected samples, WP-B5). Tag-block detection and decoding follow
  LlamaFirewall's MIT hidden_ascii scanner (see NOTICE).

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/scanners tests/scanners.test.ts
```

- `false-clean-contract.test.ts` drives **every** CLI adapter through a stub
  binary against each adversarial shape (empty report, lost report, unparseable
  report, nonzero-because-it-found-something, diagnostics-only stderr).
- `captured-run.test.ts` and `tests/fixtures/output/` prove each parser against
  real captured output; regenerate with `node scripts/capture-scanner-fixtures.mjs`.
- `licensing.test.ts`, `coverage-vocabulary.test.ts`, `unavailable-tool-policy.test.ts`,
  `parsers.test.ts`, `failure-handling.test.ts`, `api-adapters.test.ts`,
  `heuristic-adapters.test.ts`, `documentation-shapes.test.ts` cover the rest.

Coverage floor: **78% lines** for `src/scanners/**` in `vitest.config.ts`, pinned
from the CI-measured figure.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a tool that breaks
quietly and reads as a clean result.

## Never

- Never add a CLI adapter without all four: a `signals` entry, a captured-output
  fixture, a parser test, and a row in the false-clean table.
- Never let an adapter invent a finding for input the tool did not report.
- Never treat a nonzero exit as failure without checking `signals.ran`: TruffleHog
  exits 183 *because* it found secrets.
- Never add a licence value you have not read in the upstream project's own
  files, and never mark a tool `hostable: true` without a stated position in
  `NOTICE`.
- Never drop a parser or source error from a report with usable findings;
  preserve the diagnostic in `sourceErrors` (ADR 0063) without inferring file
  coverage. Only explicitly advisory native levels may stay in `warnings`;
  structured errors at any other level fail closed. If no source ID was recorded,
  retain it against an explicit no-ID label rather than inventing a source name.
- Never normalise severity at the call site; the single mapping is the contract.
