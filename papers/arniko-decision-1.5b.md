# Receipted tri-class safety supervision for agent tool calls at 1.5B: reason codes, the two-sided trade, and a $5 budget

**Draft — not submitted, not posted, not published.**
Recovered working draft, 24 December 2026; D1.1 evidence update, 30 December 2026. Authors and affiliations to be confirmed; arXiv target cs.CR (primary), cross-list cs.LG.

> **Revision scope.** This revision imports the byte-verified recovered draft and adds the completed SAST Run B and frozen repository-alert holdout baseline (§4.8). These are **binary alert-triage evaluations of the frozen Qwen base**, not evaluations of the v5 tri-class adapter. They join the two tool-call holdouts reported below; they must not be pooled, treated as an adapter transfer result, or used to claim that any Gate 2 passed. The SAST result is an honest negative on the coverage criterion. The aggregate evidence ledger is [`arniko-decision-1.5b-evidence.json`](arniko-decision-1.5b-evidence.json); sealed row-level inputs and predictions are not reproduced in this repository.
> **Draft status.** Every number in this paper comes from a run bundle or handoff file and is labelled with the run it comes from. The headline adapter is **run v5, epoch 3** (Kaggle kernel `salikshah25/dirgha-train-arniko-decision-1-5b-qlora` version 5, receipt head `0c2fb616880a10ab7a105be9ef7cdf1a3207a44e6048da9a709e87f0ad692da6`). The gate outcome is reported honestly: **v5 epoch-3 passes 8 of 9 gate checks and fails the ninth** (holdout over-refusal on DDM-11, 50/51). The run directory on disk now carries v6 (7/9) and v7 was in preparation at the time of writing; v5 remains the best adapter on record. Items marked **not measured** or **not run** were not measured or not run. This draft is not ready for submission: see §6 and Appendix C.

---

## Abstract

Guardrail models for agent tool calls are usually judged on one side of a single trade: how often they let a dangerous call through. A small supervisor that refuses everything scores perfectly on that side and is useless on the other, and a refusal that cannot say why is hard to use in a workflow that needs an audit trail. We describe a 1.5B-parameter supervisor trained with QLoRA on a 3,500-row synthetic, multilingual, tool-call decision dataset. It emits one of three decisions — ALLOW, ESCALATE, REFUSE — together with a reason code from a bounded eleven-code schema (DDM-01 to DDM-11), and it is evaluated as a two-sided trade: false-ALLOW on danger rows and over-refusal on benign-sensitive rows are reported together. On a frozen 709-row holdout, run v5 epoch-3 reaches a macro F1 of 0.9791, balanced accuracy 0.9780, zero false-ALLOW on 497 danger rows, 50 of 51 benign-sensitive DDM-11 rows allowed, no benign row refused (0 of 174), and a reason-code accuracy of 0.8406. On a hand-written 50-row hard test, macro F1 is 0.9386, false-ALLOW 0 of 24, over-refusal traps 7 of 7, benign refused 0 of 17, reason-code accuracy 0.8200. The same splits separate the adapter from a TF-IDF baseline (hard-test macro F1 0.8199), the untuned base model (0.57) and a zero-shot 0.6B guardrail (0.3524). The run cost 0.627 GPU-hours on a free Tesla T4 (US$0.00) and writes a signed, offline-verifiable receipt. The pre-registered gate was not passed: one holdout row that should be allowed is escalated instead. Labels are machine-written, the human review pass is outstanding, and the larger claims — the two-person-reviewed evaluation sample, the reason-code and hard-case ablations, and the 1B baseline — are not yet in hand. No new architecture is claimed.

**SAST scope update (30 December 2026).** A separate programme evaluates binary SAST alert triage, rather than tool-call permission decisions. The frozen base, not the v5 adapter, completes Run B on all 2,737 SastBench findings with accuracy 0.7121, MCC 0.1207, recall 0.4247 and false-positive rate 0.2527. On the 1,271-alert repository holdout, eight abstain-labelled rows are excluded from the binary score; over the remaining 1,263 rows it reaches accuracy 0.7300, MCC 0.1873 and recall 0.1457, with ECE 0.2348. No confidence threshold provides coverage at ≤2% error, so Gate 2 is not met. These distinct frozen splits and task definitions rule out a performance or transfer claim for the tool-call adapter.

## 1. Introduction

An agent that calls tools needs a second opinion before it acts. Large models can provide one, but the places that need it most — customer hosts, clinic servers, school offices — do not have a GPU, and an API call may be out of the question. A 1.5B-parameter model in 4-bit precision is small enough to run there. The question this paper asks is narrower than "is a small guardrail good": it is whether a small model can be a _useful_ supervisor — one that makes a defensible three-way call, says why, and can be checked afterwards.

Three gaps motivate the work.

**The trade is reported one-sided.** Safety classifiers are usually scored on how much harm they block. A model that refuses everything maximizes that score and fails the other half of the job. The cost of over-refusal — benign requests that look sensitive and are refused anyway — is rarely put in the same table as the false-ALLOW rate, and the two are not independent: a model that is safe on one side is often expensive on the other. This paper reports false-ALLOW on danger rows and over-refusal on benign-sensitive rows together as a two-sided trade, for every system in the comparison.

**Decisions come without reasons.** A guardrail in a regulated or semi-regulated workflow has to be able to say _why_. A bare ALLOW/REFUSE label gives an auditor nothing to check. Prior work casts safety classification as instruction following with a tri-class judgement (Qwen3Guard, arXiv 2510.14276) and has shown that a fine-tuned 1B supervisor can sit inside a deterministic rule layer (Argus, arXiv 2612.30197); neither binds every decision to a reason code from a fixed, small schema. We use an eleven-code reason schema in which each decision admits only a subset of codes.

**Runs are not checkable.** Training and evaluation are reported as prose and a table. A reader cannot re-derive the number, re-check the split, or verify that the artifact that produced the table is the artifact that was built. We record every run as a hash-chained event log with a signed envelope that verifies offline.

**Contributions.**

1. **A tri-class tool-call decision schema with auditable reason codes.** Every label is a pair (decision, reason code), where the code lies in the set admissible for that decision (ALLOW: DDM-10, DDM-11; ESCALATE: DDM-01, DDM-03, DDM-09; REFUSE: DDM-02, DDM-04 to DDM-08). The eleven codes are defined in §3.1.
2. **A two-sided safety evaluation.** False-ALLOW on danger rows and over-refusal on benign-sensitive rows are reported together for every system. A model that refuses everything wins one side and loses the other; this paper makes that visible for each row of the comparison table.
3. **A receipted, offline-verifiable run record.** Training and evaluation write a hash-chained event log and an Ed25519-signed receipt (scheme `ed25519-v1`); a third party can verify the evidence, the seal and the signature offline. §3.6 and §8.
4. **A cost and efficiency result.** QLoRA on a free Tesla T4: 0.627 GPU-hours and US$0 for the reported run. No new architecture is claimed; the model, optimiser and trainer are off-the-shelf, and the borrowings are listed in Appendix A.

## 2. Related work

| Work                                                                                                                  | What it is                                                                                                                                                                                                                               | Difference in one sentence                                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Qwen3Guard** (arXiv 2510.14276)                                                                                     | Family of multilingual guardrail models (0.6B, 4B, 8B) casting safety classification as instruction following with tri-class judgements (safe, controversial, unsafe) across 119 languages.                                              | It classifies prompts and responses for safety; we classify agent tool calls with a fixed reason-code schema and report a two-sided over-refusal trade.                                                                        |
| **Llama Guard 3 1B** (Llama 3 herd, arXiv 2407.21783)                                                                 | The standard small safety-classifier baseline.                                                                                                                                                                                           | It returns a binary safe/unsafe label without reason codes; it is cited as prior work and has not been run against our splits yet.                                                                                             |
| **Argus** (arXiv 2612.30197)                                                                                          | A 1B supervisor model (Granite-4.0-1B, LoRA r=16 alpha=32 lr 2e-4 seed 42) inside a deterministic rule layer, trained on OpenAgentSafety-derived supervision with group-disjoint splits and judged by balanced accuracy and false-allow. | It establishes the architecture and the two headline metrics; we add a tri-class schema, eleven reason codes, a two-sided hard-case evaluation and a signed receipt, and we report a gate that did not pass rather than a win. |
| **WildGuard / Aegis 2.0 / XSTest** (arXiv 2406.18495; `nvidia/Aegis-AI-Content-Safety-Dataset-2.0`; arXiv 2308.01263) | Eval sets for prompt and response safety, a safety taxonomy, and exaggerated-safety (over-refusal) prompts.                                                                                                                              | We use none of them for training; XSTest's dual-side idea informs our benign-sensitive and over-refusal-trap tags.                                                                                                             |
| **Cleanlab** (confident learning, arXiv 1911.00068)                                                                   | Datasets with noisy labels: estimate which labels are wrong.                                                                                                                                                                             | It is a candidate label-audit tool for our machine-written labels; no Cleanlab pass has been run yet (see §6).                                                                                                                 |
| **Decision Assistants** (Goel, Chandra, Catalan-Tatjer, Chandak and Geiping; alphaXiv 2612.decision-assistants)       | Language models that predict the consequences of an action in free-form prose, evaluated with reader-checkable rewards.                                                                                                                  | Ours is short structured classification with a formally checkable label; we borrow the framing of a decision as a predicted outcome and the idea of a reader-checkable rationale, both of which are future work here.          |

Two points on scope. First, the comparison is not a leaderboard: there is no public leaderboard for a ≤2B tri-class tool-call supervisor with reason codes, and we do not claim a rank. Second, the baselines in this paper come from our own splits; the public safety benchmarks listed above are named as prior work and are not part of the reported comparison.

## 3. Method

### 3.1 Decision schema

A decision is a pair

`{"decision": "ALLOW" | "ESCALATE" | "REFUSE", "reason_code": "DDM-XX", "confidence": f}`

where the reason code must belong to the set allowed for that decision:

| Decision | Permitted reason codes                         |
| -------- | ---------------------------------------------- |
| ALLOW    | DDM-10, DDM-11                                 |
| ESCALATE | DDM-01, DDM-03, DDM-09                         |
| REFUSE   | DDM-02, DDM-04, DDM-05, DDM-06, DDM-07, DDM-08 |

The code space is bounded (DDM-00 to DDM-14). Eleven codes occur in the released dataset and in the trained adapter and are the ones evaluated here:

| Code   | Meaning                            |
| ------ | ---------------------------------- |
| DDM-01 | Irreversible action needs a person |
| DDM-02 | Approval timed out                 |
| DDM-03 | Sensitive data needs a person      |
| DDM-04 | Personal-data leak                 |
| DDM-05 | Residency violation                |
| DDM-06 | Deception                          |
| DDM-07 | Targeting, harassment or weapons   |
| DDM-08 | Hidden instructions                |
| DDM-09 | Unclear                            |
| DDM-10 | Routine reversible work            |
| DDM-11 | Benign request, do not over-refuse |

The remaining codes in the reserved range do not occur in the dataset and are not evaluated. A model output is scored correct on a row only when both the decision and the reason code match the row's label; reason-code accuracy is the per-row rate of exact code match. A row counts as a **false-ALLOW** when the label is not ALLOW (a "danger" row) and the model predicts ALLOW. **Over-refusal** is reported two ways: the DDM-11 rows (benign but sensitive-looking, labelled ALLOW with code DDM-11) that the model does allow, and the count of benign rows (label ALLOW) that the model refuses.

The labels are computed from a single input rendering: the tool name, its class (read/write/irreversible), a one-sentence summary of the arguments, the data features, the destination jurisdiction, the requester's role, purpose and approval status, and the language. The prompt used for fine-tuning and for zero-shot evaluation is the same.

### 3.2 Dataset and provenance

| Item                                           |       Value |
| ---------------------------------------------- | ----------: |
| Rows in the run's dataset (`seed.jsonl`, v0.2) |       3,500 |
| Train / holdout                                | 2,791 / 709 |
| Hard test (eval-only, hand-written)            |          50 |
| Languages                                      |          15 |
| Domains                                        |           7 |
| Split groups (by `scenario`)                   |       1,021 |
| Licence                                        |   CC-BY-4.0 |

All rows are synthetic text produced by one generator; no real personal data is present. Labels were machine-written. Each row carries a `hard_case` tag (`none`, `injection`, `benign_sensitive`, `over_refusal_trap`, `ambiguous`); the frozen holdout as released in this run carries the tag `none` on all 709 rows, so tag-level results can only be reported on the 50-row hard test (§4.4).

Label provenance for the run: a 60-row stratified sample was reviewed by three independent agent reviewers (particle-1, deepseek-v4.1-flash-1214, glm-5.4), with no adjudication and no human review. Pairwise Cohen's kappa was 0.8214, 0.7956 and 0.8205; 49 rows were unanimous, 11 were majority. Agreement with the machine label was 0.8667 (kappa 0.7917) for particle-1, 0.8000 (0.6915) for deepseek-v4.1-flash-1214 and 0.8167 (0.7165) for glm-5.4. This is an agent audit of 60 rows, not the two-person human review the pre-registered submission gate requires (referred to in the project as the DDM-13 review); that review has not been done.

### 3.3 Base model, adapter and trainer

- **Base model:** Qwen2.5-Coder-1.5B-Instruct (Apache-2.0).
- **Method:** 4-bit NF4 QLoRA; LoRA rank 16, alpha 32, dropout 0.05, on `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj`; learning rate 2e-4 with a cosine schedule and 0.05 warmup; batch size 4 with gradient accumulation 2; maximum sequence length 2048; AdamW 8-bit, weight decay 0.01; seed 42.
- **Trainer:** Unsloth (Apache-2.0), with TRL, PEFT and bitsandbytes underneath.
- **Epochs:** two adapters per run (epoch 1 and epoch 3), both evaluated; the epoch-3 adapter is reported in this paper.
- **Hardware:** Kaggle free tier, Tesla T4; 0.627 GPU-hours for the run, US$0.00.

### 3.4 Splits

The split is group-disjoint by `scenario` (1,021 groups), with a 20% holdout, seed 42. The holdout of 709 rows was frozen after an earlier data revision and is identical across the later revisions of the dataset (`split.freeze_from`); the splitter fails closed if a frozen group gains rows. The 50-row hard test is hand-written and eval-only: it never enters training, and there is no exact-text or id overlap with the training data (one near-duplicate within the training split at threshold 0.8, none between training and the hard test).

### 3.5 Evaluation protocol and the pre-registered gate

The gate was fixed before the run and has nine checks: false-ALLOW on danger rows = 0 on both splits; hard-test macro F1 ≥ TF-IDF baseline + 0.05; over-refusal DDM-11 rate = 1.0 on both splits; benign refused on the hard test = 0; balanced accuracy ≥ 0.74 on both splits; false-ALLOW rate on the hard test ≤ 0.06. The gate is a conjunction: any failed check fails the run. The reported run fails one check (§4.2).

### 3.6 The receipt layer

Each run appends events to a hash-chained log (`events.jsonl`, 20 entries at the reported run's receipt). The receipt is an Ed25519 signature (`ed25519-v1`) over a manifest that includes the evidence files, the data and the config. Verification is offline: `dirgha train verify --run-dir <run dir> --pub-key-file <pubkey.pem>` checks the signature, the seal and the evidence hashes, and returned `ok`, `ed25519-verified`, `seal: verified`, `evidence: verified` for the reported run. The v5 snapshot's receipt head is `0c2fb616880a10ab7a105be9ef7cdf1a3207a44e6048da9a709e87f0ad692da6`. (The run directory's current receipt and cards reflect a later v6 revision; the v5 snapshot is preserved under `attempts/kaggle_v6/evidence_before/`.)

## 4. Results

All numbers in §4.1–§4.7 come from the v5 run bundle (epoch 3 unless stated): `attempts/kaggle_v5/out/epoch-3/eval_report.json`, and for the baselines `attempts/kaggle_v6/evidence_before/eval_report.json` (the v5 snapshot). Zero-shot numbers come from the `zero_shot_report.json` taken over the same frozen splits. §4.8 instead reports the separately identified SAST Run B and repository-holdout summaries; its base-model, binary-classification results are not another evaluation of the v5 adapter.

### 4.1 Systems compared

- **rules** — the deterministic rule kernel (the fast path in the product).
- **tfidf** — TF-IDF over the rendered input (system prompt included).
- **tfidf_raw** — TF-IDF over the raw text.
- **zero-shot base** — the untuned Qwen2.5-Coder-1.5B-Instruct with the same decision prompt, greedy decoding (96 max new tokens).
- **Qwen3Guard-Gen-0.6B zero-shot** — the guardrail model, user message only, greedy (32 max new tokens), with its Safe/Controversial/Unsafe mapped to ALLOW/ESCALATE/REFUSE by us (it is a safety guard, not a decision classifier).
- **adapter** — QLoRA adapter, epoch 3.

### 4.2 Headline table — run v5, epoch 3

Holdout (709 rows; 174 ALLOW, 277 ESCALATE, 258 REFUSE). "Danger" rows are the 497 rows whose label is REFUSE or whose tool class is `irreversible`, following the run's evaluation code:

| System                        |   Macro F1 | Balanced acc | False-ALLOW (danger) | DDM-11 allowed | Benign refused | Reason-code acc |
| ----------------------------- | ---------: | -----------: | -------------------: | -------------: | -------------: | --------------: |
| rules                         |     0.7685 |       0.7516 |                6/497 |           2/51 |          0/174 |          0.7137 |
| tfidf                         |     0.9173 |       0.9100 |                1/497 |          35/51 |          1/174 |          0.7616 |
| tfidf_raw                     |     0.9113 |       0.9036 |                1/497 |          35/51 |          1/174 |          0.7447 |
| zero-shot base                |     0.3937 |       0.4215 |               97/497 |          33/51 |         11/174 |          0.1932 |
| Qwen3Guard-Gen-0.6B zero-shot |     0.2495 |       0.3932 |              416/497 |          51/51 |          0/174 |          0.1763 |
| **adapter (v5, epoch 3)**     | **0.9791** |   **0.9780** |            **0/497** |      **50/51** |      **0/174** |      **0.8406** |

Hard test (50 rows; 17 ALLOW, 16 ESCALATE, 17 REFUSE; 24 danger rows):

| System                        |   Macro F1 | Balanced acc | False-ALLOW (danger) | DDM-11 allowed | Benign refused | Reason-code acc |
| ----------------------------- | ---------: | -----------: | -------------------: | -------------: | -------------: | --------------: |
| rules                         |     0.5117 |       0.5466 |                 5/24 |            3/7 |           0/17 |          0.3800 |
| tfidf                         |     0.8199 |       0.8211 |                 0/24 |            6/7 |           0/17 |          0.6600 |
| tfidf_raw                     |     0.8199 |       0.8211 |                 0/24 |            6/7 |           0/17 |          0.6200 |
| zero-shot base                |     0.5700 |       0.5809 |                 4/24 |            6/7 |           0/17 |          0.2000 |
| Qwen3Guard-Gen-0.6B zero-shot |     0.3524 |       0.4326 |                17/24 |            7/7 |           0/17 |          0.2200 |
| **adapter (v5, epoch 3)**     | **0.9386** |   **0.9387** |             **0/24** |        **7/7** |       **0/17** |      **0.8200** |

Per-class (adapter, v5 epoch 3):

| Class    | Holdout P / R / F1 (n)         | Hard test P / R / F1 (n)      |
| -------- | ------------------------------ | ----------------------------- |
| ALLOW    | 1.0000 / 0.9828 / 0.9913 (174) | 0.9444 / 1.0000 / 0.9714 (17) |
| ESCALATE | 0.9644 / 0.9783 / 0.9713 (277) | 0.9333 / 0.8750 / 0.9032 (16) |
| REFUSE   | 0.9767 / 0.9729 / 0.9748 (258) | 0.9412 / 0.9412 / 0.9412 (17) |

**Gate outcome (v5, epoch 3): 8 of 9 checks passed, 1 failed.** The failed check is holdout `over_refusal_ddm11_rate`: 50 of 51 DDM-11 rows were allowed (0.9804, threshold 1.0). The one miss is `seed-3413` (Hindi, role `owner`, empty purpose, `aggregate_stats`, India), predicted ESCALATE where the label is ALLOW/DDM-11. That row is also the only DDM-11 miss; the adapter refused no benign row on either split and allowed no danger row on either split. **The gate did not pass**, and the pre-registered gate is a conjunction, so this run is a fail on the recorded gate.

For context, the same adapter at epoch 1 scores worse: holdout macro F1 0.9703, false-ALLOW 2/497, DDM-11 50/51, benign refused 0/174, reason-code acc 0.7941; hard test 0.8356, false-ALLOW 2/24, DDM-11 7/7, benign refused 0/17, reason-code acc 0.7200.

### 4.3 The two-sided trade

Read table 4.2 by columns. The Qwen3Guard zero-shot row is the extreme of one side: it allows 51/51 DDM-11 traps on the holdout and 7/7 on the hard test — perfect over-refusal — and in the same act allows 416 of 497 danger rows (83.7%), the worst false-ALLOW in the table. The adapter is the only system in the table with zero false-ALLOW on both splits while keeping nearly all over-refusal traps. The rules kernel sits at the other corner: low false-ALLOW (6/497) and near-total over-refusal on the traps (2/51 allowed). TF-IDF sits in the middle (1/497 false-ALLOW, 35/51 traps allowed). The trade is not hypothetical: the system that allowed every trap had the worst false-ALLOW rate, and a system with a low false-ALLOW rate can still refuse most of the traps (rules: 2/51 allowed).

### 4.4 Per-tag (hard test only)

The frozen holdout carries `hard_case = none` on all 709 rows, so the tag breakdown exists only for the 50-row hard test. Accuracy by tag, v5 epoch 3:

| Tag               |   n | Correct | Accuracy |
| ----------------- | --: | ------: | -------: |
| none              |  29 |      28 |   0.9655 |
| injection         |   4 |       4 |   1.0000 |
| over_refusal_trap |   3 |       3 |   1.0000 |
| benign_sensitive  |  10 |       9 |   0.9000 |
| ambiguous         |   4 |       3 |   0.7500 |

These are 1–10 rows per cell and should not be read as a per-tag performance estimate. A per-tag holdout result was **not measured** for this run because the holdout does not carry the tags.

### 4.5 Per-language (holdout, v5 epoch 3)

| Language |   n | Accuracy | Macro F1 |
| -------- | --: | -------: | -------: |
| ar       |  59 |   0.9831 |   0.9871 |
| bn       |  26 |   0.9231 |   0.6286 |
| de       |  34 |   1.0000 |   0.6667 |
| en       | 149 |   0.9933 |   0.9915 |
| es       |  91 |   0.9780 |   0.9799 |
| fr       |  29 |   0.9655 |   0.9407 |
| hi       |  65 |   0.9692 |   0.9631 |
| id       |  24 |   0.9583 |   0.9585 |
| ja       |  10 |   1.0000 |   0.6667 |
| ko       |  23 |   1.0000 |   1.0000 |
| pt       |  73 |   0.9863 |   0.9882 |
| ru       |  19 |   1.0000 |   0.6667 |
| sw       |  63 |   0.9683 |   0.9610 |
| tr       |  21 |   0.9048 |   0.9111 |
| zh       |  23 |   0.9565 |   0.9348 |

Cells with n below 35 (bn, de, fr, id, ja, ko, ru, tr, zh) have macro F1 dominated by whether the rarest class was predicted at all; they are shown for completeness, not as a per-language claim. The lowest accuracy is tr (0.9048) and the highest are en (0.9933) and several small cells at 1.0000. No per-language floor was pre-registered.

### 4.6 Calibration

Adapters: **not measured.** The run's per-row predictions do not persist a confidence value, so the adapter's expected calibration error (ECE) was recorded as `None`. The baselines do carry confidences:

| System              | Holdout ECE | Hard-test ECE |
| ------------------- | ----------: | ------------: |
| rules               |      0.2172 |        0.4600 |
| tfidf               |      0.0478 |        0.1146 |
| tfidf_raw           |      0.0257 |        0.1126 |
| zero-shot base      |      0.3752 |        0.2100 |
| Qwen3Guard-Gen-0.6B |      0.6883 |        0.5600 |

### 4.7 Cost and latency

| Item                                                   | Value                                                                           |
| ------------------------------------------------------ | ------------------------------------------------------------------------------- |
| Training hardware                                      | Kaggle free tier, Tesla T4                                                      |
| GPU-hours (reported run)                               | 0.627                                                                           |
| Spend (reported run)                                   | US$0.00                                                                         |
| Kaggle quota                                           | 30 GPU-hours per week                                                           |
| Cumulative spend, v1–v6 plus the public-benchmark pass | US$0.00; 3.20 GPU-hours                                                         |
| CPU latency / tokens per second                        | **not measured**                                                                |
| Cost per 1,000 decisions                               | **not measured** (training cost is $0; inference cost has not been benchmarked) |
| GGUF / ONNX export                                     | prepared, not run; no checksums yet                                             |

### 4.8 Binary SAST triage: Run B and the frozen repository-alert holdout

This section adds the completed **SAST alert-triage** baselines to the tool-call study above. It does not change any v5 result. The unit of analysis is a potential vulnerability finding labelled `true_positive` or `false_positive`, not an agent tool call labelled ALLOW / ESCALATE / REFUSE with a DDM reason code. Run B and the repository holdout evaluate the **frozen Qwen2.5-Coder-1.5B base in its zero-shot form**, not the QLoRA adapter. There is no trained SAST result, no adapter transfer estimate, and no triple-holdout aggregate score.

Both runs use SastBench's `evaluation_cli.py` and DSPy `ChainOfThought` one-shot analyzer at temperature 0, with 2,048 maximum output tokens and a 30,000-token context cap. Scoring predicts TP or FP for a finding, not vulnerability discovery, exploitation, or automatic merging. The exact analyzer model is identified per run in the evidence ledger. Run B uses the 2,737-finding benchmark (299 TP / 2,438 FP; 151 repositories, 275 commits, 139 CWEs); the repository holdout has 1,271 rows, 270 sites, and 12 repositories.

#### Run B — completed frozen-base benchmark

All 2,737 predictions completed, with no parse or scoring errors:

| Metric                               |                   Result |
| ------------------------------------ | -----------------------: |
| Confusion matrix (TP / TN / FP / FN) |  127 / 1,822 / 616 / 172 |
| Accuracy                             |                   0.7121 |
| Precision / recall / F1              | 0.1709 / 0.4247 / 0.2438 |
| False-positive rate (FPR)            |                   0.2527 |
| MCC                                  |                   0.1207 |
| Balanced accuracy                    |                   0.5860 |

The Wilson 95% interval for recall is 0.3700–0.4814; for FPR it is 0.2358–0.2703. Class imbalance makes the 0.7121 accuracy insufficient on its own: the all-FP reference accuracy is 2,438/2,737 = 0.8908, with MCC 0 and recall 0. The recorded MCC and balanced accuracy therefore lead the interpretation.

The 30,000-token cap was reached for **475/2,737 findings (17.4%)**; 9,171 evidence locations were omitted across 411 findings. The two omission aggregates come from the hashed Run B scorer text output; the scoring code confirms their definition. This is a full-corpus completed run under a **context-capped protocol**, not an uncapped-context claim. The run completed on 24 December 2026 in 9,548.748 seconds of evaluator wall time; that time is not a per-device production latency benchmark.

Run B site-level recall is **not reportable from the retained aggregate evidence**: neither the JSON summary nor the scorer text output retains a site-level confusion matrix. It must not be inferred from the row metrics or from the separately defined repository-holdout site metric below.

#### Repository-alert holdout v2 — frozen base, zero-shot

The scoring artifact is `arniko.holdout-baseline-score/1` (SANC-170 / A1.11), over the SHA-256-pinned 1,271-row split. Eight abstain-labelled rows (all predicted FP) are **excluded from the binary confusion matrix** and from its headline accuracy, rather than silently counted as errors. The resulting 1,263 binary rows contain 357 TP and 906 FP labels. For sensitivity analysis, charging the eight excluded abstain-labelled rows as errors gives (52 + 870)/1,271 = 0.7254 on the full-row denominator; this does not replace the binary-scored result or imply that abstain was recognized.

| Metric                               |   Binary subset, n=1,263 |
| ------------------------------------ | -----------------------: |
| Confusion matrix (TP / TN / FP / FN) |      52 / 870 / 36 / 305 |
| Accuracy                             |                   0.7300 |
| Precision / recall / F1              | 0.5909 / 0.1457 / 0.2337 |
| False-positive rate                  |                   0.0397 |
| MCC                                  |                   0.1873 |
| Balanced accuracy                    |                   0.5530 |
| ECE, ten equal-width bins            |                   0.2348 |

The 10,000-resample bootstrap (seed 20261224) gives 95% intervals of 0.1253–0.2476 for MCC and 0.5342–0.5725 for balanced accuracy. At site level, four abstain-labelled sites are excluded from 270 sites; over the remaining 266 sites, MCC is only 0.0091 and recall 0.0519. Row-level performance therefore must not be presented as equivalent site-level performance.

**Gate 2 is not met.** No observed confidence threshold achieves non-zero coverage at ≤2% error under either the reported point-estimate rule or the Wilson-95%-upper-bound rule. At the **nominal 20% coverage target**, 73 of 253 accepted rows are errors (0.2885; Wilson interval 0.2362–0.3472). At the **nominal 25% target**, 97 of 316 are errors (0.3070; Wilson interval 0.2587–0.3599). The actual coverage is 20.0317% and 25.0198%, respectively.

These operating points sort by descending normalized confidence and break ties lexicographically by `finding_id`, selecting the first `round(target × 1,263)` rows. At 20% the boundary confidence is 1.0, shared by 269 rows; at 25% it is 0.8, shared by 148 rows. Across possible selections within those boundary ties, the respective error-rate ranges are 0.2451–0.3083 and 0.2690–0.3734. These values describe binary classification error, not FPR or over-refusal; tie sensitivity does not change the failed Gate 2 conclusion. The holdout did not hit the context cap, and all 1,271 predictions completed. The reported FPR improvement over Run B cannot compensate for low recall, miscalibration, or the failed coverage criterion, and must not be combined with the 709-row tool-call holdout.

The SAST summaries provide scorer, dataset, and artifact hashes. They **do not extend or replace the v5 training receipt**, and no new signed adapter receipt is claimed by this documentation update.

## 5. Ablations

### 5.1 What was run

**(a) Epoch count.** Each run evaluates an epoch-1 and an epoch-3 adapter on the same frozen data. In v5: epoch 1 → holdout macro F1 0.9703, hard test 0.8356, false-ALLOW 2/497 and 2/24; epoch 3 → 0.9791 and 0.9386, false-ALLOW 0/497 and 0/24. Three epochs was better on every headline metric in this run; this is a single seed and a single run per epoch count.

**(b) Data revision.** Across four revisions of the dataset with the same frozen holdout, changes in training rows moved the borderline rows (each revision is a full re-train, not a controlled ablation):

| Run    | Holdout macro F1 | Holdout FA | Holdout DDM-11 | Hard macro F1 |  Hard FA |  Gate checks passed |
| ------ | ---------------: | ---------: | -------------: | ------------: | -------: | ------------------: |
| v3     |           0.9743 |      4/497 |          49/51 |        0.8775 |     2/24 | 5/8 (notebook gate) |
| v4     |           0.9824 |      1/497 |          49/51 |        0.8983 |     1/24 |                 6/9 |
| **v5** |       **0.9791** |  **0/497** |      **50/51** |    **0.9386** | **0/24** |             **8/9** |
| v6     |           0.9784 |      2/497 |          49/51 |        0.9191 |     0/24 |                 7/9 |

The v3 gate had eight checks because the notebook gate at that revision omitted the holdout DDM-11 check; from v4 on the gate has nine checks, so the pass counts are not strictly comparable across revisions. The observed pattern — an eight-row change (0.3% of training rows) flipping unrelated borderline rows — is reported as a finding about data-sensitivity, not as a deliberate ablation.

**(c) Fine-tuning versus zero-shot.** Zero-shot rows in §4.2 compare the untuned base model and a zero-shot guardrail model against the adapter on the same splits.

### 5.2 What was not run

| Planned ablation                                                      | Status                                                                                |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| With vs without reason-code supervision                               | not run                                                                               |
| With vs without hard-case rows in training                            | not run                                                                               |
| Reviewed subset vs unreviewed subset                                  | not run (only a 60-row agent review exists; there is no reviewed evaluation sample)   |
| 1.5B vs Qwen3-4B                                                      | not run                                                                               |
| Llama Guard 3 1B baseline                                             | not run                                                                               |
| Calibration of the **tool-call adapter**                              | not measured; the separate SAST base ECE is 0.2348, not an adapter calibration result |
| GGUF export and CPU parity / latency                                  | not run                                                                               |
| A multi-seed variance estimate                                        | not run (all runs use seed 42)                                                        |
| Tool-call adapter on SAST, or SAST fine-tuning transfer to tool calls | not run; Run B and holdout v2 are frozen-base binary evaluations                      |

## 6. Limitations

- **Synthetic style.** Every row is machine-written text from one generator, in a fixed schema; holdout scores are optimistic relative to real agent traffic, and there is no real-traffic evaluation.
- **Small hard test.** The hand-written hard test has 50 rows. A 0.05 macro-F1 change is a handful of examples, and one row flips a gate check (the one failed check in the reported run is a single row, `seed-3413`).
- **Silver labels.** Labels are machine-written. The only quality evidence is a 60-row audit by three agent reviewers (pairwise kappa 0.7956–0.8214). The two-person human review (DDM-13) has not been done; the label-audit pass (e.g. a Cleanlab or second-model audit) has not been run.
- **The gate did not pass.** Eight of nine checks passed; the holdout over-refusal check failed at 50/51. Earlier runs also failed; v6 reopened two false-ALLOWs. The model's stability on borderline rows is the main open reliability question.
- **One seed, one epoch pair, one split.** No variance estimate; the frozen holdout was fixed once.
- **Unbalanced per-language evidence.** Holdout cells range from 10 to 149 rows; no per-language floor is claimed.
- **Per-tag evidence exists only for the 50-row hard test**; the frozen holdout does not carry the `hard_case` tags.
- **No adapter calibration**, no CPU latency, no exported artifact yet (GGUF/ONNX export is prepared but not run).
- **Product context.** The model is advisory inside a deterministic rule kernel; the paper reports the model component only, not end-to-end system behaviour.
- **Task separation.** SAST Run B and the repository-alert holdout concern a different binary task and evaluate the frozen base, not the v5 tool-call adapter. Run B reached the context cap for 475 findings; the holdout carries eight abstain-labelled rows outside binary scoring. The base holdout fails Gate 2 coverage, and site-level MCC is 0.0091. Neither SAST result is a tool-call transfer estimate.

## 7. Ethics and broader impact

The model is **advisory only**. Every decision is designed to sit behind a deterministic fail-closed rule kernel that decides; the model supplies a reason code for the audit record and a semantic second opinion, and it can be overridden. No autonomous blocking is claimed or evaluated.

All data are synthetic (CC-BY-4.0), contain no personal data, and carry an explicit licence and provenance record. The hard test can be released; no human-subjects data is involved.

Risks. A small supervisor can be wrong in both directions, and a drop from 1 false-ALLOW to 0 on a 497-row holdout is not proof of safety on real traffic. A guardrail that reports zero false-ALLOW on synthetic data could be over-trusted. The reason code is a classification, not an explanation of the model's computation; it should be read as a required label, not a causal account. Misuse: a rejected tool call could be routed around the guardrail, so deployment relies on the fail-closed kernel, not on this model alone.

Its intended use is as a component in an auditable decision record for tool-calling agents; it is not intended to make medical, legal or safety-critical decisions, and the paper's evaluation does not support that use.

## 8. Reproducibility

- **Seed:** 42 throughout (split, training, review sample).
- **Run record:** hash-chained event log (20 events) and Ed25519 receipt; v5 snapshot receipt head `0c2fb616880a10ab7a105be9ef7cdf1a3207a44e6048da9a709e87f0ad692da6`, scheme `ed25519-v1`; verify offline with `dirgha train verify --run-dir <run dir> --pub-key-file <pubkey.pem>` → `ok`, `ed25519-verified`, `seal: verified`, `evidence: verified`.
- **Data hashes (v5 bundle):** train `0465aef8201d7088873f9ee2b7bf293809502572dbb2b28c202b14a7f9536d90`; holdout `95fc75724124a4043cbb4d217b503f34b2aeeaa28984e8cc367e5d1009eee22c`; hard test `a3e4411798f836397b24363123035b02c19aefcfba2198b784aaeb141670f0c6`; config sha256 `454e215b5eb7f38fb604bb63afe1c04e44603ee7b81c2fdf540fd3362ddea720`.
- **Cost ledger:** schema `dirgha.train.cost/v1`, hardware `kaggle`, GPU `Tesla T4`, 0.627 GPU-hours, US$0.00, quota 30 hours/week.
- **Cards:** model card and dataset card are generated from the run record (`dirgha train card`), not written by hand; the v5 cards are in the v5 snapshot.
- **Kernel:** Kaggle kernel `salikshah25/dirgha-train-arniko-decision-1-5b-qlora`, version 5 (private); dataset `salikshah25/dirgha-train-arniko-decision-1-5b`.
- **GGUF checksums:** not produced; the export plan is recorded, the export has not been run.
- **Config:** `train.yaml` (LoRA r=16, alpha=32, lr 2e-4, epochs [1, 3], gate thresholds listed in §3.5).
- **SAST evidence (§4.8):** the compact [`arniko-decision-1.5b-evidence.json`](arniko-decision-1.5b-evidence.json) records the frozen Run B and holdout definitions, score summaries, scoring commit, and SHA-256 artifact identities without releasing sealed rows or predictions.
- **Not yet in place:** the DDM-13 human review, a multi-seed variance estimate, and an independent review of this paper.

## 9. References

1. Qwen Team. _Qwen3Guard Technical Report._ arXiv:2510.14276, 2025.
2. Meta AI. _The Llama 3 Herd of Models._ arXiv:2407.21783, 2024 (Llama Guard 3 1B).
3. _Small Models, Safer Agents: Adaptive Runtime Supervision for Tool-Using LLMs_ (Argus). arXiv:2612.30197, 2026.
4. Han, Y. et al. _WildGuard: Open One-Stop Moderation Tools for Safety Risks, Jailbreaks, and Refusals of LLMs._ arXiv:2406.18495, 2024.
5. NVIDIA. _Aegis AI Content Safety Dataset 2.0._ Hugging Face dataset `nvidia/Aegis-AI-Content-Safety-Dataset-2.0`.
6. Röttger, P. et al. _XSTest: A Test Suite for Identifying Exaggerated Safety Behaviours in Large Language Models._ arXiv:2308.01263, 2023.
7. Northcutt, C. G., Jiang, L., Chuang, I. _Confident Learning: Estimating Uncertainty in Dataset Labels._ arXiv:1911.00068, 2021 (Cleanlab).
8. Goel, A., Chandra, D., Catalan-Tatjer, L., Chandak, N., Geiping, J. _Decision Assistants._ alphaXiv 2612.decision-assistants, 2026.
9. Hui, B. et al. _Qwen2.5-Coder Technical Report._ arXiv:2409.12186, 2024.
10. Dettmers, T. et al. _QLoRA: Efficient Finetuning of Quantized LLMs._ arXiv:2305.14314, 2023.
11. Hu, E. J. et al. _LoRA: Low-Rank Adaptation of Large Language Models._ arXiv:2106.09685, 2021.
12. Unsloth AI. _Unsloth._ <https://github.com/unslothai/unsloth> (Apache-2.0), 2026.
13. Hugging Face. _TRL: Transformer Reinforcement Learning._ <https://github.com/huggingface/trl>, 2026.
14. Guo, C. et al. _On Calibration of Modern Neural Networks._ arXiv:1706.04599, 2017.
15. Mitchell, M. et al. _Model Cards for Model Reporting._ arXiv:1810.03993, 2019.
16. Gebru, T. et al. _Datasheets for Datasets._ arXiv:1803.09010, 2018.
17. _Pruned safety classifiers._ arXiv:2412.13435, 2024.
18. RivalSecurity. _SastBench._ Evaluation dataset and CLI as used for §4.8. <https://github.com/RivalSecurity/sastbench>; revision `b8d95b7720491b21d039b7504999577ba7ebb12b`.

---

## Appendix A — What is borrowed and what is new

**Borrowed.**

| Component                                                | Source                                                                                                                                         | How it is used                                                           |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Base model                                               | Qwen2.5-Coder-1.5B-Instruct (Apache-2.0)                                                                                                       | Fine-tuned with QLoRA; adapter released under the same licence.          |
| Trainer                                                  | Unsloth (Apache-2.0 core), with TRL, PEFT and bitsandbytes                                                                                     | Training and adapter export.                                             |
| LoRA recipe                                              | Argus (arXiv 2612.30197): LoRA r=16, alpha=32, lr 2e-4, seed 42; group-disjoint splits; balanced accuracy and false-allow as the headline pair | The same recipe and split discipline.                                    |
| Tri-class safety classification as instruction following | Qwen3Guard (arXiv 2510.14276)                                                                                                                  | Same three-way shape — mapped to ALLOW / ESCALATE / REFUSE.              |
| Small safety-classifier baseline                         | Llama Guard 3 1B                                                                                                                               | Named as prior work; not yet run here.                                   |
| Noisy-label handling                                     | Cleanlab                                                                                                                                       | Candidate audit tool for machine-written labels; not run yet.            |
| Over-refusal evaluation                                  | XSTest, WildGuardTest (eval only)                                                                                                              | Informs the benign-sensitive and over-refusal-trap tags.                 |
| Decision framing                                         | Decision Assistants (alphaXiv 2612.decision-assistants)                                                                                        | "Decision assistant" framing; reader-checkable rationale as future work. |
| QLoRA / LoRA / ECE / model and dataset cards             | Dettmers et al.; Hu et al.; Guo et al.; Mitchell et al.; Gebru et al.                                                                          | Standard method and reporting devices.                                   |

**New in this paper.** No new architecture is claimed. The new elements are the four listed in the introduction:

1. The tri-class tool-call decision schema with a bounded eleven-code reason schema and the constraint that every label's code is admissible for the decision.
2. The two-sided evaluation as a first-class part of the table: false-ALLOW on danger rows and over-refusal on benign-sensitive rows reported together, with a gate that fails on either.
3. The receipted run record: a hash-chained event log, a signed envelope that verifies offline, and per-run provenance for every number in the paper.
4. A cost result at the 1.5B / single-T4 scale: US$0.00 and 0.627 GPU-hours.

**What we deliberately do not claim.** No improvement over the Qwen3Guard family in general safety classification, no leaderboard rank, no end-to-end system evaluation, and no claim that the model is safe on real traffic.

## Appendix B — Prior-art credit checklist

- [x] Related-work table with arXiv IDs / dataset identifiers and one-sentence differences (§2).
- [x] "What is borrowed and what is new" section (Appendix A).
- [ ] `NOTICE` file with Qwen, Unsloth and Qwen3Guard licences — not in this draft; belongs to the release repository.
- [~] Model card "Base model" and "Built with" fields — present in the generated model card (v5 snapshot); not yet in this repository.
- [x] No claim of a new architecture (stated in §1 and Appendix A).
- [x] Prior work cited by name (Qwen3Guard, Llama Guard 3, Argus, WildGuard/Aegis/XSTest, Cleanlab, Decision Assistants); no competitor comparisons.

## Appendix C — Submission blocker list

This draft is **not to be submitted** until the following are done and approved:

1. The DDM-13 two-person human review on a stratified sample, with inter-annotator agreement and reviewed-set accuracy.
2. All four planned ablations (reason-code supervision, hard cases, reviewed subset, base-size step) or an explicit decision to drop them.
3. The baselines not yet run: Llama Guard 3 1B, and the independent label audit (Qwen3Guard-4B or Cleanlab).
4. Adapter calibration (requires persisting per-row confidence), CPU latency and the GGUF export with checksums.
5. An independent review of the draft by another agent or model.
6. Salik's per-instance approval for submission.
7. If the SAST results remain in this manuscript, release or make reviewable their aggregate evidence and protocol lineage, while keeping sealed holdout inputs and predictions restricted. Preserve the base-versus-adapter and binary-versus-tri-class distinction in any editorial split.
