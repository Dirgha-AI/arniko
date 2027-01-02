# The R11 mechanical adjudicator

Decides a finding packet with a rule where a rule can decide it, and says
`NOT_POWERED` where none can. It makes no model call and needs no GPU.

This is the Phase 1 adjudicator from R11, with its hardened credential
pre-filter. It reads the shipped secrets pack and the shipped advisories
database, so a decision is a statement about the rules Arniko actually ships.

## The contract

One packet in, one decision out:

| Decision | Meaning |
|---|---|
| `T` | The rule's required condition is violated at the cited source. The finding holds. |
| `F` | The required condition holds at the cited source. The finding does not hold. |
| `UNDECIDABLE` | No literal predicate over the bytes settles the claim. The row is `NOT_POWERED`. |

A `T` is **rule-matched in the cited source**. It is never a confirmed live
credential, and the string "confirmed live credential" appears in no output.
A secrets `T` passes the credential pre-filter and its match is reported as a
`sha256:` digest, never as any part of the value.

## NOT_POWERED is not a finding

Every undecidable case keeps its row, with `status: NOT_POWERED` and a `route`:

- `prove` - the pinned source was fetched and the claim is about code, so the
  proof harness can settle it by execution.
- `human_triage` - there is no usable source, or the claim is agentic
  telemetry with no code context. A person reads it.

Nothing is dropped. `--prove PATH` writes the prove-routed rows as JSONL, and
`r11-triage-queue.jsonl` is written beside the decisions whenever a case needs
a person. The summary counts both routes.

## Usage

```bash
python3 tools/r11-adjudicator/r11_mechanical_adjudicator.py \
  --out r11-out --prove r11-out/prove-queue.jsonl
```

| Flag | Default | What it is |
|---|---|---|
| `--out` | `r11-out` | Directory for the decisions, coverage table and triage queue. |
| `--prove` | none | Write the prove-routed `NOT_POWERED` rows here. |
| `--frame` | `$R11_ROOT/base/devcalib-frame/devcalib-repo-files.jsonl` | Repo group to pinned commit. |
| `--packet` | the DEV and CALIB packets under `$R11_ROOT` | Repeatable finding packet JSONL. |
| `--registry` | `$R11_ROOT/base/class-registry/class-registry-frozen-v1.json` | The frozen class registry. |
| `--secrets-pack` | `rules/secrets/arniko-secrets.yml` | The shipped credential pack. |
| `--advisory-db` | `$ARNIKO_ADVISORY_DB` or `~/.arniko/bundled-advisories.sqlite` | The unpacked advisories database. SCA is `NOT_POWERED` without it. |
| `--src-cache` | `$R11_ROOT/work/src_cache` | Pinned source blobs, named by the sha1 of their URL. |

`R11_ROOT` defaults to `~/.capy/work/r11-mech-gate`. The frozen frame, packets
and registry are R11 artefacts and are not in this repository. The tool refuses
a missing input by name and exits 2; it never invents an empty one.

## Outputs

- `r11-adjudication-decisions.jsonl` - one row per packet: decision, status,
  route, rule id, detail, source URL, path and wording.
- `r11-coverage-table.json` - the summary and the per-class table over the
  whole registry.
- `r11-triage-queue.jsonl` - the human-triage rows, when any exist.
- the prove queue at `--prove`, when asked for.

## Measured coverage

Measured on the 400 W2 fixture packets on 2 January 2027, hardened run. These
are the numbers in the R11 handoff, not a claim about a different corpus.

| Family | n | T | F | NOT_POWERED |
|---|---:|---:|---:|---:|
| secrets | 30 | 20 | 2 | 8 |
| SCA | 199 | 195 | 0 | 4 |
| IaC | 37 | 36 | 0 | 1 |
| github-actions-pinning and other unregistered | 66 | 32 | 0 | 34 |
| C-family SAST | 68 | 0 | 0 | 68 |
| **Total** | **400** | **283** | **2** | **115** |

The mechanical tier decided 71.25% of the fixture mix at zero model cost.
The other 28.75% is `NOT_POWERED`: 74 routed to prove and 41 to human triage.
The per-class table is in `docs/mechanical-adjudication.md`.

All 400 fixtures are scanner findings, so the set measures decidability, not
precision. Every decided case came back `T` except the two the pre-filter
demoted to `F`.

## What it does not do

- No SCA decision from a GIT (commit range) entry: those ranges are skipped.
- IaC literal checks cover a subset: Dockerfile last `USER` and `HEALTHCHECK`,
  and six Kubernetes predicates. Any other IaC claim is `NOT_POWERED`.
- C-family SAST is never decided mechanically. It needs dataflow or semantic
  reasoning.
- The pre-filter checks the shape of a value, not whether a provider accepts
  it. It never probes a credential.

## Tests

```bash
python3 -m unittest discover -s tools/r11-adjudicator/tests -t tools/r11-adjudicator
```

Requires Python 3 and PyYAML. The demo fixture under `fixtures/demo/` is
synthetic. `tests/test_r11_integration_replay.py` replays the 400 W2 packets
and skips, by name, when the frozen inputs are not present.
