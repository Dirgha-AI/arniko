# Real-repository precision study — records

The records behind [docs/benchmark-real-repos.md](../../docs/benchmark-real-repos.md):
the default install (`arniko scan`, no `--tools`, no rule source named) over 32
public repositories, and the labels of all 136 non-informational alerts by three
independent models plus an adjudication pass.

## Files

| File | What it holds |
| --- | --- |
| `scan-summary.json` | Per-repository commit, licence, source-line count, exit code, scanner coverage, rule packs and finding counts; totals by scanner, state, severity and rule. |
| `alerts.jsonl` | One line per finding: scanner, rule, severity, state, location, message. Credential values are redacted. |
| `annotation-items.jsonl` | One line per non-informational alert: the alert, its file context, the rule definition and the state. This is the dossier the reviewers read. |
| `annotation.schema.json` | `arniko.annotation/1`, the record schema. |
| `CODEBOOK.md` | Labelling codebook v1.1: threat model, decision procedure, CWE family rules. |
| `ADDENDUM.md` | Rules for `arniko-secrets` and `arniko-iac` alerts. |
| `REVIEWER-INSTRUCTIONS.md` | The brief each reviewer received. |
| `annotations-kimi.jsonl` | Reviewer A (Kimi K3.1 Pro), 136 records. |
| `annotations-glm.jsonl` | Reviewer B (GLM-5.3-Flash), 136 records. |
| `annotations-deepseek.jsonl` | Reviewer C (DeepSeek V4.1 Flash 1214, `auditor` role), 136 records. |
| `annotations-adjudication.jsonl` | Adjudicator (fresh Kimi K3.1 Pro thread), the 4 records with no majority. |
| `ANNOTATION-NOTES-*.md`, `ADJUDICATION-NOTES.md` | Each reviewer's counts, decisive patterns and caveats. |
| `precision.json` | Per-reviewer precision with Wilson 95% intervals, pairwise Cohen's κ, consensus, adjudication, final counts, disagreements. |
| `scripts/` | `expand-annotations.mjs` (judgments to `arniko.annotation/1`), `compute-precision.mjs` (precision, agreement, consensus, adjudication), `render-report.mjs` (this study's page). |

## Redaction

Credential values in `alerts.jsonl` and `annotation-items.jsonl` are replaced with
`<REDACTED_...>`, `[redacted]` or asterisk masking before the files are written.
No live credential is stored here. The secrets labels are judged from path and
context, as `ADDENDUM.md` §A states.

## Reproduce

```sh
arniko scan --target <repo-dir> --format json -o <repo>.json
node benchmark/real-repos/scripts/compute-precision.mjs --items benchmark/real-repos/annotation-items.jsonl \
  --kimi benchmark/real-repos/annotations-kimi.jsonl \
  --glm benchmark/real-repos/annotations-glm.jsonl \
  --deepseek benchmark/real-repos/annotations-deepseek.jsonl \
  --adjudication benchmark/real-repos/annotations-adjudication.jsonl \
  --out benchmark/real-repos/precision.json
node benchmark/real-repos/scripts/render-report.mjs
```
