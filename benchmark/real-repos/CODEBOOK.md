# Arniko alert labelling codebook (week-3 pilot, v1.1)

**Status:** v1.1 — revised after the 240-alert week-3 pilot (26 `true_positive`, 213 `false_positive`, 1 `abstain`) and particle-1 adjudication of the 41 reviewer disagreements; freeze after reviewer sign-off.  
**Schema version:** `arniko.annotation/1` (machine schema: `annotation.schema.json`).  
**Contract references:** Phase 0 `REPORT.md` §3.1 (unit of analysis), §3.2 (`arniko.triage.verdict/1`), §3.3 (label provenance), §3.7 (ledger), §4.2 (CVE-fix candidate logic).  
**Scope:** one real SAST alert at a pinned commit, from the licensed 10–20-repository pilot. Labels are per alert, not per CVE, file, or commit. No exploitation, patch generation, or auto-merge is part of this task.

## 1. Unit of analysis and label vocabulary

One record = one scanner alert:
`(scanner_name, scanner_version, rule_id, rule_pack_digest, repo_url, commit_sha, file_path, line, cwe_reported)`.
Exact duplicates are collapsed to one alert id; retain scanner provenance and raw alert text. One alert can contribute one reviewer label; double review creates two independent annotation records and one adjudicated final label.

Final annotation label is exactly one of:

| `label` | Meaning (short) | Required evidence |
|---|---|---|
| `true_positive` | The security weakness claimed by the alert (same CWE or an allowed family match, §4) is present at the pinned commit and is reachable under the stated threat model, or is confirmed by an applicable CVE fix whose diff closes the path. | At least one `sink` or `root_cause`/`source` evidence item showing the weakness; if CVE-derived, the `diff_evidence` relation is `fix_closes_path`. |
| `false_positive` | The claimed weakness is absent or fully mitigated at the pinned commit: safe API / prepared statement / strict allowlist / escaping / constant / test-only / unreachable (including a source outside the §2 threat model, §2.1). | Positive evidence of safety (`validation`, `sanitization`, `test_only`, `constant`, `reachability`, `decoy_patch`, or `context`) — never merely “no CVE”. |
| `abstain` | The label cannot be determined from the pinned snapshot and allowed evidence (missing dependency/build context, ambiguous dataflow, unknown framework behaviour, conflicting CWE, out-of-scope language, insufficient snapshot, or caller reachability that depends on an external caller not in the snapshot, §2.2). | At least one `missing_evidence` entry; `next_action.kind` is `human_review` or `needs_context`. **Never** forced into TP or FP. |

Mapping to the Gate 0 ledger: the ledger's `label` field uses `true_positive | false_positive | unsure` (§3.7); annotation `abstain` is written to the ledger as `unsure` with `annotation_label: "abstain"`. `unsure`/`abstain` is kept as its own stratum and reported separately; it is never counted as a positive or a negative in binary metrics. The model's `arniko.triage.verdict/1` verdict uses `abstain` (§3.2).

`reachability` is positive safety evidence when it shows that the only source is outside the §2 threat model (e.g. a trusted local OS/operator path, §2.1). It is not sufficient when an external caller not present in the snapshot could supply untrusted data (§2.2); that case is `abstain`, not `false_positive`.

## 2. Threat model used to decide reachability

A reported weakness is a **true positive** only if the vulnerable path can be reached from an untrusted input under the deployment model frozen for the run: HTTP request data (query, form, headers, cookies, JSON), file upload, deserialized network payload, or an authenticated-but-untrusted tenant boundary. Local scripts, admin-only CLIs, build tools, test fixtures, and constant-only values are **not** untrusted sources unless the alert explicitly concerns a supply-chain or privilege-boundary scenario. When reachability depends on configuration or an external caller not present in the snapshot, use `abstain` with `missing_evidence`.

### 2.1 Trusted local, OS, operator and plugin-host sources

The following sources are trusted and outside the §2 untrusted-input list:

- OS profile/application-data paths (`SHGetFolderPathA`), e.g. WavPack `cli/utils.c` `get_app_path()` and Winamp `winamp/in_wv.c` `get_app_path()`;
- operator-selected save/output paths in desktop and plugin hosts, e.g. Audition `audition/cool_wv4.c` `lpszFilename` supplied by the host entry point;
- plugin-host-supplied paths and local CLI arguments chosen by the operator;
- build-time resources and constants.

Rules:

1. A real memory-safety defect in a path fed only by a trusted local source is `false_positive` on `reachability` evidence (or tracked separately as a local-correctness issue), **never** `true_positive`. Examples: `cli/utils.c:448,453,456` (destination `char file_path[MAX_PATH]`; a fixed log suffix can overrun it for an extreme local profile path, but no §2 untrusted input reaches the copy → FP, medium confidence; alerts `e747cb6cb2a0e6d1`, `87c9964cf26dec8d`, `03db92881a6c40a9`); `audition/cool_wv4.c:236,237` (host-supplied filename length is not bounded in the snapshot, but the sole source is the trusted operator's output path → FP on `reachability`, medium confidence, not TP by speculation; alerts `4ae8ec6ed9ea361f`, `4cdb418ff70281e3`).
2. "Destination-size + fixed suffix" arithmetic is positive `constant`/`validation` evidence. Example: Winamp `winamp/in_wv.c:181,188,191,324` — `get_app_path()` copies a static `char file_path[MAX_PATH]` (MAX_PATH = 260) into `char dllname[512]` and appends a fixed ≤20-char suffix (260 + 20 < 512), so the copy is provably safe → FP, high confidence (alerts `f04444a6434972ac`, `1020b00865092102`). Do not abstain for an external host path-length contract when the source is trusted or the local destination is shown bounded.
3. A source outside the §2 threat model is sufficient positive safety evidence for `false_positive` via `reachability`. Conversely, "no internal source found" is **not** sufficient when an external caller could supply untrusted data (§2.2).

### 2.2 Library/API caller reachability

When the alert is in library code, distinguish the library's own behaviour from a caller's use of a general-purpose API:

1. **Library implements or exposes the unsafe primitive/operation itself → label on the library's code.** The library is the component under review; the public API or configuration path is the reachability evidence. Examples: njs `external/njs_webcrypto_module.c:2441,2480` (`njs_algorithm_hash_digest` returns `EVP_sha1()` for the public SHA-1 algorithm name and as its default branch → TP; alert `08520b63713bf57d`); pion/dtls `pkg/crypto/hash/hash.go:58,61` (`Algorithm.Digest` computes `md5.Sum`/`sha1.Sum`; `Algorithm.Insecure()` classifies both as insecure for DTLS 1.2 and `config.InsecureHashes` wires them into handshake signature schemes → TP; alert `5ed2f956e6a03dd0`); pgjdbc `MD5Digest.java:33` (`MD5Digest.encode` builds the PostgreSQL `md5` authentication token from password + user + server salt, reached from the connection auth path → TP; alert `50f9103ab082f380`). No `missing_evidence` is needed; cite the public API/entry point and the primitive computation.
2. **Caller-dependent misuse → `abstain`.** If the library method is a general-purpose builder/API whose misuse requires an external caller flow not present in the snapshot, label `abstain` with `missing_evidence` naming the missing caller/framework flow and `next_action.kind = needs_context`. Example: mikel/mail `lib/mail/message.rb:1644` (`part(params)` → `Part.new(params)`; alert `7b652127b270565d`); whether untrusted request parameters reach it depends on the embedding application/framework, which is not in the pinned snapshot. Expected `missing_evidence` wording: "Whether the embedding application passes untrusted request parameters into Mail::Message#part / Part.new; the snapshot contains only the library builder API and no caller or framework context." Absence of an internal HTTP source is not positive safety evidence for `false_positive` (§7).

## 3. Decision procedure (apply in order)

1. **Resolve the alert.** Confirm `file_path` exists in the pinned snapshot, the cited line/hunk exists, and the language matches the rule. If the alert is stale (file missing, line mismatch, generated/vendored copy, wrong language) → `abstain` and record the mismatch; do not invent a label.
2. **Identify the claimed class.** Read `rule_id`, scanner message, `cwe_reported`, and the rule's `metadata.arniko.class`/`metadata.cwe`. Record both claimed and verified CWE.
3. **Find the source and sink.** Read only the pinned snapshot and the allowed read-only evidence (file ranges, grep, definitions, references). Cite `path:start_line-end_line` for `source`, `sink`/`root_cause`, and any `validation`/`sanitization` step. A sink without a reachable source is not enough for TP; cite reachability or use `abstain`. For library code, apply the caller-reachability distinction in §2.2: a library that implements or exposes the unsafe primitive is labelled on its own code; caller-dependent misuse with no caller in the snapshot is `abstain` with `missing_evidence`.
4. **Check mitigations.** Look for parameterized queries/prepared statements, strict allowlists, output escaping/encoding, path canonicalisation/containment, safe deserialization, constant keys, dead code, test-only code, or an effective patch. Record positive safety evidence, not absence of evidence. Purpose or context is **not** mitigation: for CWE-327 apply the §4.1 weak-crypto purpose matrix ("protocol-mandated", "spec-required", "opt-in", "integrity-only" explain why the primitive exists and are not positive safety evidence). For formatting sinks, check the destination against the worst-case file-controlled width (§4.2): cumulative `sprintf`/`strcat` fields and `%f`/`%g` of file-derived floats.
5. **CWE check.** If the real weakness is a different family from the claimed CWE (e.g. claimed SQLi but the only issue is XSS), label `false_positive` for the alert's claim (note the separate real issue in `notes` for a separate finding); if the family mapping is ambiguous or the scanner CWE is wrong and the real class is unclear → `abstain`. Apply the family-specific rules in §4.1 (CWE-327) and §4.2 (CWE-120).
6. **CVE-fix-derived context.** When the alert comes from a CVEfixes fix pair (`vulnerable = fix parent`, `fixed = fix`):
   - candidate TP: alert is in the vulnerable snapshot, the fix diff touches the cited sink/path, the CWE matches, and the diff actually closes the path (not a rename/move/unrelated refactor);
   - candidate negative: alert is still present unchanged in the fixed snapshot or in untouched code — still **requires** positive safety evidence before `false_positive`;
   - if the alert disappears only because of a rename/move, or the diff/CWE is ambiguous → `abstain`; never infer a label from “commit mentions CVE” or “no CVE” alone.
7. **Special code strata.** Test files, fixtures, mocks, examples, generated/bundled code, and decoy patches get `false_positive` with `test_only`/`constant`/`decoy_patch`/`context` evidence when they are not shipping reachable code; if the code is also shipped or reachability is unclear → `abstain`. Test-only weak-crypto fixtures (e.g. WavPack `wvtest` hashing local test fixtures) and code compiled out are `false_positive` (§4.1).
8. **Write the label and evidence.** Binary labels require non-empty `evidence`; abstain requires non-empty `missing_evidence`. Add a short note naming the decisive fact. A label with no evidence item is a schema error. For a repeated `(repo_url, rule_id, file_path, line)` site across snapshots, reuse the shared rationale but re-resolve citations per snapshot (§6).

## 4. CWE family matching

The scanner's reported CWE is preserved verbatim. A `verified_cwe` is recorded when the reviewer finds a different but equivalent weakness. Allowed family matches (ordered: same CWE first, then parent/child within the family):

| Family | Match set (examples, not exhaustive) |
|---|---|
| Injection — SQL | CWE-89, CWE-564, CWE-943 (SQL/NoSQL injection context) |
| Injection — command/code | CWE-78, CWE-77, CWE-88, CWE-94, CWE-95, CWE-96, CWE-97, CWE-917 |
| Cross-site scripting | CWE-79, CWE-80, CWE-83, CWE-84, CWE-85, CWE-86, CWE-87 |
| Path traversal / file access | CWE-22, CWE-23, CWE-36, CWE-73, CWE-98, CWE-434 |
| Deserialization | CWE-502, CWE-501 |
| Credentials/secrets | CWE-798, CWE-259, CWE-321, CWE-522 |
| Weak cryptography | CWE-327, CWE-328, CWE-326, CWE-329, CWE-330, CWE-338 |
| XML/XXE | CWE-611, CWE-827 |
| Auth/session/access | CWE-287, CWE-306, CWE-352, CWE-613, CWE-614, CWE-1004 |
| SSRF/redirect | CWE-918, CWE-601 |
| Buffer/memory | CWE-119, CWE-120, CWE-121, CWE-122, CWE-125, CWE-787, CWE-134 |

Anything outside the same family is not a TP for this alert; record the discrepancy and use `abstain` if the real class itself is uncertain.

### 4.1 Weak-crypto purpose matrix (CWE-327 family)

Purpose and context explain why a weak primitive exists; they are not positive safety evidence under §3 step 4 or §7. Decide by what the computed digest actually protects:

| Purpose of the computed weak primitive | Label | Confidence / evidence |
|---|---|---|
| Credential authentication or challenge-response (protocol-mandated: pgjdbc `MD5Digest.encode` → PostgreSQL `md5` auth token, reached from the connection auth path) | `true_positive` (CWE-327) | `medium`; cite `root_cause`/`sink` and the auth-path `reachability` |
| Handshake signing/verification (spec-required or opt-in/config-gated: pion/dtls `Algorithm.Digest` computes `md5.Sum`/`sha1.Sum`; `config.InsecureHashes` feeds handshake signature schemes) | `true_positive` (CWE-327) | `medium`; cite the computation, the `Insecure()` classification, and the config/handshake path |
| Integrity comparison over untrusted file data where a mismatch fails the operation (WavPack `md5_diff` verify path over decoded audio; pack/verify helper) | `true_positive` (CWE-327) | `high`; cite the digest computation and the mismatch check |
| Caller-selectable signing/digesting exposed by a library (spec-required: njs WebCrypto SHA-1 via the public SHA-1 algorithm name → `njs_algorithm_hash_digest` returns `EVP_sha1()`) | `true_positive` (CWE-327) | `medium`; cite the public name mapping and the digest branch |
| Test-only fixtures (WavPack `wvtest` hashing local test fixtures) | `false_positive` | `test_only` evidence |
| Local non-security checksum display or source-side working checksum storage (optional binary-tag checksum display) | `false_positive` | `constant`/`context` evidence |
| Code compiled out (e.g. diagnostics behind a compile guard disabled in the checked-in configuration) | `false_positive` | `context` evidence |
| Strong primitive, or only a constant/identifier/declaration naming a weak algorithm without computing it | `false_positive` | `constant`/`context` evidence |

Rules:

1. **Protocol-mandated, spec-required and opt-in/config-gated primitives are `true_positive`** when the code actually computes the withdrawn digest in one of the security-relevant roles above and no §3 step 4 mitigation applies. A library that exposes a config-gated weak primitive (DTLS `InsecureHashes`, WebCrypto SHA-1) is `true_positive` when the configuration path wires it into a security-relevant operation; it is not `abstain` merely because the caller must opt in. "Protocol-mandated", "IETF/WebCrypto registry", "integrity-only" and "opt-in" are purpose/context, not mitigations.
2. **Confidence rubric.** Record `label_confidence: medium` for protocol/spec-mandated and opt-in/config-gated weak-crypto TPs (pgjdbc, pion/dtls, njs) and flag them for a post-v1.1 audit; direct integrity verification over untrusted file data is `high` confidence (WavPack).
3. **`false_positive` requires positive safety evidence** (`test_only`, `constant`, `context`, or a strong/absent primitive), not merely the absence of a CVE or a purpose rationale.
4. **Do not promote a weak-crypto TP to a different claim** (e.g. password forgery): the verified CWE stays CWE-327 unless the code supports the stronger claim.

### 4.2 Buffer/memory sub-rules (CWE-120 family)

**Cumulative formatting widths.** For `sprintf`/`strcat` accumulation into a fixed buffer, sum the **worst-case file-controlled widths** of every appended field — not typical values — plus separators and the NUL terminator. If the worst-case sum exceeds the destination size and the path is reachable from untrusted file data → `true_positive` for CWE-120.

- `cli/wvunpack.c:2439` (`dump_file_info`, alert `c0ce3fb678efc92c`): nine file-derived fields are accumulated into `char str[80]` with `sprintf`/`strcat` and no bound check. The 32-char MD5 hex field, up to 20-digit 64-bit sample count, 10-char channel mask/mode/sample-rate slots and 9 separators exceed 80 bytes for crafted files; reached by `wvunpack -i` on an opened untrusted `.wv` file → TP, high confidence. A sum based on typical values ("79 chars max") is wrong.
- `cli/wvunpack.c:2196,2198` (`dump_summary`, alerts `88dd1b572da32379`, `650ac7cb12501907`): the speaker-name loop appends to `char modes[80]`; file-controlled `num_channels`/`channel_mask` via `read_channel_info` admits ≥32 channels with a 32-bit mask, driving up to ~113 bytes; reached via `wvunpack -s` → TP. (Both reviewers agreed; same cumulative-width rule.)
- When every appended field is bounded by a constant or a validated domain and the worst-case sum fits, label `false_positive` with `constant`/`validation` evidence.

**Float-to-text formatting.** `%f`/`%g` of a file-derived float can exceed a fixed destination because the integer part expands up to the finite float range, and normalization may create extreme or infinite values. Do not assume "bounded album peak"; require a width check on the destination for ReplayGain-style peak fields.

- `cli/wvgain.c:834,840` (alerts `7b2db7a208eb3fe5`, `b2bcc9de4acc3690`): `track_peak`/`album_peak` comes from decoded file samples (`calc_stereo_peak`) and is passed to `sprintf(value, "%.6f", peak)` into `char value[20]`. An extreme finite magnitude writes far more than 20 bytes; reachable from an untrusted `.wv` file → TP CWE-120, medium confidence (depends on the decoding path preserving the extreme float).
- Contrast: `cli/wvgain.c:831,838` formats a histogram-derived gain clamped to ≤64 dB → `false_positive` with `constant`/`validation` evidence; title percentages bounded by their 0-to-1 progress contract are likewise `false_positive`.

## 5. Annotation schema (fields)

Each reviewer record validates against `annotation.schema.json` (`arniko.annotation/1`):

- Identity/context: `annotation_id`, `alert_id`, `review_round` (`primary`/`secondary`/`adjudication`/`audit`), `reviewer_id`, `reviewer_role`, `labeled_at`, `supersedes`.
- Alert context: `repo_url`, `commit_sha`, `snapshot_sha256`, `file_path`, `line`, `claimed_cwe`, `scanner_evidence{scanner_name, scanner_version, rule_id, rule_pack_digest, message, severity, raw_alert_sha256}`.
- Decision: `label` (`true_positive`/`false_positive`/`abstain`), `verified_cwe` (or null), `label_source` (`cve_fix_history`/`diff_manual_review`/`scanner_fp_review`/`adjudication`/`audit`), `label_confidence` (`high`/`medium`/`low`).
- Evidence: `evidence[]` with `{path, start_line, end_line, role, note, snapshot_sha256}`; roles are the contract's §3.2 vocabulary (Phase 0 `REPORT.md`): `source`, `sink`, `validation`, `sanitization`, `reachability`, `test_only`, `constant`, `decoy_patch`, `context` (plus `root_cause` where the schema allows it).
- Diff/CVE evidence: `diff_evidence` object or null: `{cve_id, fix_commit, parent_commit, file, hunk_sha256, relation}` with relation ∈ `fix_closes_path | fix_unrelated | alert_unchanged | renamed | unknown`.
- Uncertainty: `missing_evidence[]` (required non-empty for abstain), `next_action{kind, reason}` (`none`/`human_review`/`needs_context`), `notes`.

`reachability` evidence supports either a TP path from an untrusted source (§2) or an FP whose only source is outside the §2 threat model (§2.1).

Citation integrity: every `evidence.path` must resolve inside the pinned snapshot (no absolute paths, `..`, symlinks, or traversal), line ranges must exist, and `snapshot_sha256` (when present) must match. The annotation tool rejects a record whose citation fails.

No schema change is required for v1.1: all six clarifications use existing fields and evidence roles (`reachability`, `constant`, `validation`, `context`, `test_only`, `missing_evidence`, `next_action`, `label_confidence`, `notes`).

## 6. Week-3 pilot: 200–300 alerts, double review, agreement

- **Pilot scope:** all alerts produced by the week-3 pipeline on the 10–20 licensed pilot repositories (vulnerable + fixed snapshots). If the pool exceeds 300, sample 300 with a recorded seed, stratified by repo, language, scanner/rule, CWE, and severity; include all high/critical alerts and all CVE-derived candidate positives. If the pool is smaller (e.g. first-party rules produce fewer than 200 alerts), report the actual count honestly and do not pad with unlicensed/benchmark alerts.
- **Double review:** every pilot alert is independently labelled by two reviewers with security background, blind to each other's label. Each reviewer writes a separate `annotation.schema.json` record (`review_round=primary` and `review_round=secondary`).
- **Adjudication:** an independent security engineer adjudicates **100%** of disagreements (and any `abstain` that blocks a binary decision), producing `review_round=adjudication` and the final ledger label. Record every post-audit label change.
- **Audit:** random audit of at least 20% of all labels (for a 300-alert pilot, 100% is feasible and preferred); report number audited and changes.
- **Repeated code sites across fix commits (pilot observation):** the same static finding recurs in several historical snapshots, so alert records are not independent. The week-3 pilot produced 472 alert records that collapse to 166 distinct `(repo_url, rule_id, file_path, line)` sites; the 240-record sample covers 144 distinct sites. Record the unit of analysis explicitly (record vs deduplicated site) in the agreement report; if scoring records, report the number of distinct sites and a clustered bootstrap CI over sites rather than treating every record as independent. The 200–300 band above applies to records; if the site-level pool is below 200, report the actual distinct-site count instead of padding.
- **Duplicate-site reuse (v1.1):** when the same `(repo_url, rule_id, file_path, line)` site recurs across different parent commits/snapshots (e.g. wvunpack MD5 verify, njs SHA-1, pion/dtls hash), the reviewer may reuse the site's decisive invariant with one shared rationale. Each record still keeps its own identity (`annotation_id`, `alert_id`, `commit_sha`, `snapshot_sha256`), its own `diff_evidence`, and per-snapshot evidence citations resolved at that commit (paths, line ranges, hashes); never copy line numbers or hashes across snapshots without re-resolving them. `notes` may state the shared rationale and cite sibling alert ids. Agreement metrics still cluster by site (clustered bootstrap CI over sites, above).
- **Agreement measurement (`scripts/agreement.py`):** compare reviewer A vs reviewer B before adjudication. Report:
  - raw agreement (3-class);
  - Cohen's κ (3-class) with 95% CI (bootstrap over alerts);
  - binary Cohen's κ after excluding both-abstain/any-abstain as a separate stratum (report the exact handling);
  - per-class agreement and the 3×3 confusion matrix;
  - the list of disagreements with evidence refs.
  - Proposed pilot calibration target: binary κ ≥ 0.70 and abstain rate ≤ 20% on the pilot; these are **assumed calibration targets**, not validated minima. If missed, revise the codebook and re-review a fresh subset before week 4; never tune labels to model outputs.
- **Calibration rule:** codebook clarifications discovered during pilot are versioned (`v1.0` → `v1.1`), with a change log entry and a list of affected alerts. Codebook or label-definition changes are prohibited on the holdout.

## 7. Labels are not evidence of a CVE

- “No CVE” is not a false-positive label; a fix commit not touching the line is not a false-positive label; scanner disagreement is not a label.
- Negative evidence must be positive evidence of safety (safe API/allowlist/prepared statement/escaping, test-only/unreachable, constant, decoy patch). A source outside the §2 threat model (e.g. a trusted local OS/operator path, §2.1) is sufficient positive safety evidence for `false_positive` via `reachability`; "no internal source found" is not sufficient when an external caller could supply untrusted data (§2.2).
- Purpose or context rationale ("protocol-mandated", "spec-required", "opt-in", "integrity-only") is not positive safety evidence for weak-crypto alerts; apply the §4.1 purpose matrix.
- `abstain` examples are valuable training targets for abstention/calibration; keep them as a separate stratum and document whether they are excluded from binary loss or trained as an abstain head.
- Do not use model predictions, prompts, or thresholds to define labels; do not tune the codebook on holdout.

## 8. Provenance and versioning

- Every annotation record maps to one `label` ledger row (`provenance-ledger.schema.json`): `label_source`, `evidence_refs[]`, `labeler_id`, `labeled_at`, `audit_status`, `auditor_id`, `adjudication_ref`, `label_schema_version: "arniko.annotation/1"`.
- Every scanner run gets a `scanner_run` ledger row with binary sha256, ruleset digest, command, target snapshot sha256, output sha256, alert count.
- Every selected repository/commit gets a `source_repo` row with licence SPDX, LICENSE file path/hash, confidence, and review status.
- The pilot alert file, annotation packets, adjudication file, agreement report, and codebook hash are recorded; changes are append-only.
- Change log: `1.0 (2026-12-24)` initial week-3 codebook, proposed; `1.1 (2026-12-24)` six clarifications from the 240-alert pilot and particle-1 adjudication (see §9), schema unchanged (`arniko.annotation/1`).

## 9. Changes in v1.1

Six clarifications from the 240-alert week-3 pilot and particle-1 adjudication of the 41 reviewer disagreements (final pilot labels: 26 `true_positive`, 213 `false_positive`, 1 `abstain`). No schema change: every rule uses existing fields and evidence roles.

1. **Weak-crypto purpose matrix (§4.1, referenced from §3 step 4).** Protocol-mandated, spec-required, opt-in/config-gated and integrity-only uses of MD5/SHA-1 are `true_positive` for CWE-327 when the code computes the withdrawn digest in a security-relevant operation (credential authentication, handshake signing/verification, integrity comparison over untrusted file data, or caller-selectable signing/digesting); purpose/context is not mitigation. Test-only fixtures, local non-security checksum display and compiled-out code are `false_positive`. Protocol/spec-mandated and opt-in TPs are recorded at `label_confidence: medium` and flagged for a post-v1.1 audit; direct integrity verification over untrusted file data is `high`. Examples: pgjdbc `MD5Digest.java:33`, pion/dtls `pkg/crypto/hash/hash.go:58,61`, njs `external/njs_webcrypto_module.c:2441,2480` (TP, medium); WavPack `cli/wvunpack.c:1594,1675,1742` and `cli/wavpack.c:3224,3321,3453,3518` (TP, high); `wvtest` fixtures (FP).
2. **Library/API caller reachability (§2.2, referenced from §3 step 3).** A library that implements or exposes the unsafe primitive is labelled on its own code (njs SHA-1, pion/dtls insecure hashes, pgjdbc MD5 → TP). A library method whose misuse requires an external caller flow not in the snapshot is `abstain` with `missing_evidence` and `next_action.kind = needs_context` (mikel/mail `lib/mail/message.rb:1644` `Part.new(params)`); absence of an internal source is not FP evidence.
3. **Trusted local OS/operator/plugin-host paths (§2.1, referenced from §1 and §7).** OS profile paths (`SHGetFolderPathA`), operator-selected save/output paths in desktop/plugin hosts, plugin-host-supplied paths and operator CLI arguments are outside §2. A real memory-safety defect in those paths is `false_positive` on `reachability` evidence (or a separate local-correctness tracker), never TP: `cli/utils.c:448,453,456` and `audition/cool_wv4.c:236,237` (FP, medium). "Destination-size + fixed suffix" arithmetic is positive `constant`/`validation` evidence: Winamp `winamp/in_wv.c:181,188,191,324` (`MAX_PATH` 260 + ≤20 < 512 → FP, high). Reachability from a trusted source is sufficient positive safety evidence for FP; "no internal source found" is not sufficient when an external caller could supply untrusted data.
4. **Worst-case cumulative formatting widths (§4.2, referenced from §3 step 4).** For `sprintf`/`strcat` accumulation, sum the worst-case file-controlled widths of every appended field (32-char MD5 hex, 20-digit 64-bit sample count, 10-char masks/modes, separators, NUL), not typical values. `cli/wvunpack.c:2439` (`dump_file_info`, `char str[80]`) is TP, high confidence; `cli/wvunpack.c:2196,2198` (`modes[80]` speaker loop) is the same rule.
5. **Float-to-text overflow (§4.2, referenced from §3 step 4).** `%f`/`%g` of a file-derived float can exceed a fixed destination because the integer part expands up to the finite float range (and normalization may create extreme/infinite values). ReplayGain peak fields `cli/wvgain.c:834,840` (`sprintf(value, "%.6f", peak)` into `char value[20]`) are TP, medium confidence; histogram-clamped gain formatting `cli/wvgain.c:831,838` is FP.
6. **Duplicate-site reuse (§6, referenced from §3 step 8).** The same `(repo_url, rule_id, file_path, line)` site recurring across snapshots (e.g. wvunpack MD5, njs SHA-1, pion hash) may reuse the site's decisive invariant with one shared rationale, while each record keeps its own identity, `diff_evidence` and per-snapshot citations re-resolved at its commit. Agreement metrics still cluster by site.
