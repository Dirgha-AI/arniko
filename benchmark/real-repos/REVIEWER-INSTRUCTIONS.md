# Reviewer instructions — real-repository precision study

You are an independent reviewer for a precision measurement of the Arniko
scanner on real open-source repositories. You will label **every** alert in
`annotation-items.jsonl` (136 items) exactly once.

## Read first

1. `CODEBOOK.md` — the SAST alert codebook v1.1 (labels, threat model, decision
   procedure, CWE family matching).
2. `ADDENDUM.md` — the rules for `arniko-secrets` and `arniko-iac` alerts.
3. `annotation.schema.json` — the full annotation record schema (for reference;
   you write the compact judgment below and a deterministic script expands it).
4. `annotation-items.jsonl` — one item per alert. Each item carries the repo,
   pinned commit, file path, line, scanner, rule id, claimed CWE, severity,
   reachability state, message, the rule definition, and a line-numbered code
   context (`context`, lines `context_start_line`..`context_end_line`). Some
   items include the whole file (`full_file_included: true`).

## What to write

Write one JSON object per line to the output file named in your task
(`judgments-<reviewer>.jsonl`), one line per `alert_id`, in the same order as
`annotation-items.jsonl`. Each line has exactly these fields:

```json
{
  "alert_id": "<the item's alert_id>",
  "label": "true_positive | false_positive | abstain",
  "label_confidence": "high | medium | low",
  "verified_cwe": "CWE-<n>" or null,
  "evidence": [
    {
      "path": "<the item's file_path>",
      "start_line": 123,
      "end_line": 130,
      "role": "source | sink | root_cause | validation | sanitization | reachability | test_only | constant | decoy_patch | context",
      "note": "<why this line supports the label, <= 500 chars>"
    }
  ],
  "missing_evidence": ["<only for abstain, <= 300 chars each>"],
  "next_action": {"kind": "none | human_review | needs_context", "reason": "<optional, <= 300 chars>"},
  "notes": "<short rationale, <= 2000 chars>"
}
```

## Rules the expansion script enforces

- Every `alert_id` in `annotation-items.jsonl` appears exactly once; no extra
  ids; no duplicate ids.
- `evidence` paths must equal the item's `file_path`; `start_line` and
  `end_line` must be integers within `context_start_line`..`context_end_line`
  and `start_line <= end_line`.
- At least one evidence item must cover the alert's `line`
  (`start_line <= line <= end_line`).
- `true_positive` and `false_positive` require at least one evidence item and
  an empty `missing_evidence` array; `next_action.kind` may be `none` or a
  reason for follow-up.
- `abstain` requires at least one `missing_evidence` entry and
  `next_action.kind` of `human_review` or `needs_context`.
- `verified_cwe` is `CWE-<n>` when you verified a CWE (same or allowed family
  match), else `null`.
- Do not read any other reviewer's output file. Label independently.
- Do not modify `annotation-items.jsonl`, `CODEBOOK.md`, or `ADDENDUM.md`.

## How to judge

Apply `CODEBOOK.md` §3 in order: resolve the alert at the cited line; identify
the claimed class; find source and sink (or the credential / misconfiguration);
check mitigations; check the CWE; write the label with positive evidence (never
"no CVE" alone). For `arniko-secrets` and `arniko-iac` apply `ADDENDUM.md`.
The reachability `state` in the item is the scanner's own claim; it is context,
not a label. A `present` or `unknown` state does not make an alert a false
positive by itself, and a `reachable` state does not make it a true positive.
