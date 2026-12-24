# Annotation notes — reviewer B (GLM)

Date: 2026-12-25. Input: `annotation-items.jsonl` (136 alerts, one label each).
Output: `judgments-glm.jsonl` (same order as the items file).
Labelling was independent and blind: no other reviewer's judgments or notes
were read. Only `judgments-glm.jsonl` and this notes file were written; no
input file was modified.

## Counts

By label:

| label | count |
|---|---|
| false_positive | 120 |
| true_positive | 15 |
| abstain | 1 |
| **total** | **136** |

By scanner:

| scanner | TP | FP | abstain | total |
|---|---|---|---|---|
| arniko-secrets | 0 | 61 | 0 | 61 |
| opengrep (arniko.* SAST rules) | 11 | 51 | 1 | 63 |
| arniko-iac | 4 | 8 | 0 | 12 |
| **total** | **15** | **120** | **1** | **136** |

By label and repo (TP repos): black 4 (IaC), httpcomponents-client 5 (2
WebSocket SHA-1 handshake, 3 NTLM RC4/MD5), requests 3 (DigestAuth MD5/SHA-1),
httpx 1 (DigestAuth cnonce), flask 1 (session-signing SHA-1 default),
commons-io 1 (MD5 default digest of stream-integrity API). The single abstain
is commons-lang RandomStringUtils (CWE-330 weak-random claim).

## Decisive patterns behind the labels

1. **Secrets (arniko-secrets, 61/61 FP).** Every secrets alert is a test
   fixture, example, or documentation sample: dummy proxy/HTTP URL credentials
   in PHPUnit/pytest/Jest data providers (guzzle 19, httpx 13, composer 10,
   requests 3, axios 3), the WHATWG URL test dataset (7), synthetic token
   format tables (composer BaseIOTest), [redacted] PEM keys under
   tests/testdata/_fixture paths (axios, chi, echo, gin, httpcomponents,
   redis-rb, requests), a changelog/docstring sample URL (axios CHANGELOG,
   httpx `_urls.py` docstring), and a log-redaction test (resque). No live
   credential was found. Dossier redaction meant labels rest on path/context
   per ADDENDUM A.

2. **Weak crypto — purpose matrix (CODEBOOK §4.1).** Computed withdrawn
   digests in security-relevant roles are TP at medium confidence (flagged for
   post-v1.1 audit): protocol-mandated digest-auth hashing and SHA-1-derived
   cnonces (requests 120-122, httpx 93), RFC 6455-mandated SHA-1
   Sec-WebSocket-Accept (httpcomponents 84-85), NTLMSSP/NTLMv2 RC4 and
   MD5/HMAC-MD5 (86-88), flask's default session-signing digest_method SHA-1
   (54), commons-io's MD5 default for caller-selectable stream digesting (26).
   Non-security identifier hashes are FP with `constant` evidence: composer
   cache keys/content-hash/archive names/mirror slugs (29-35, 37-38), jinja
   cache keys (109-110, 113), redis-rb Ketama MD5 ring (118), bottle ETag
   (20), PHP-Parser corpus md5 names (116), certificate fingerprint (40).

3. **IaC — shipping vs test scaffold (ADDENDUM B).** black's root Dockerfile
   builds the published psf/black image and really lacks USER/HEALTHCHECK and
   uses apt → 4 TP. guzzle's root Dockerfile is a composer test scaffold
   ("Simple project for testing Guzzle scripts") and symfony console's
   `Tests/shell-completion/Dockerfile` is an explicit local test image → 8 FP
   (`test_only`). Repo-root path alone was not treated as "ships"; the file's
   own content decided.

4. **Pattern overreach misfires (FP, `context`).** `$YAML.load($S)` matched
   `tomllib.load`, `json.load`, and `symbols.load` (black 7, 13-15; jinja
   111-112); credential-shaped NAME constants that hold property/attribute
   keys, endpoint URLs, or regexes (commons-lang SystemProperties 28,
   httpcomponents HttpClientContext 89, composer Bitbucket/GitHub 36/39);
   base64 certificate bodies matched token/API-key regexes (httpcomponents
   90-91, requests 124).

5. **Trusted-local sources (FP, `reachability`).** App-managed caches read by
   the same process/package: black cache pickle (12), blib2to3 grammar pickle
   (16-18), jinja bytecode-cache pickle+marshal (107-108), sinatra-contrib
   developer-specified YAML config (130-131); operator CLI paths in
   dev/fuzz-harness code (cJSON 24-25, PHP-Parser 114). Residual
   attacker-writable-cache/config risk is noted in `notes` but is outside the
   §2 threat model.

6. **MAC-then-deserialize mitigation (closest calls).** bottle signed-cookie
   `pickle.loads` sites (19, 21) run only after HMAC verification
   (`_lscmp(sig, base64(hmac(secret, msg)))`), the standard CWE-502
   remediation → FP at medium confidence with `validation` evidence; the
   residual risk (weak/leaked app secret) is recorded in `notes`. This was the
   genuinely debatable family in the set.

7. **Caller-dependent misuse (the one abstain).** RandomStringUtils
   (commons-lang 27): `java.util.Random` output is a weakness only if a caller
   draws a security value from the general-purpose string generator; no such
   caller flow is in the snapshot → `abstain` with `needs_context` per
   CODEBOOK §2.2.2.

8. **Express example apps (52-53).** Demo password 'foobar' in the placeholder
   DB of `examples/auth` (FP, `test_only`); `res.download(..., { root:
   FILES_DIR })` containment plus example-only status (FP, `validation`).

## Duplicate sites

Same-site alerts reuse one rationale with per-record citations (CODEBOOK §6):
guzzle CurlFactoryTest/StreamHandlerTest URL family, composer BaseIOTest
token table, httpx test_url/test_auth/whatwg.json families, requests
test_utils rows, sinatra-contrib config_file 130/131, black tomllib trio.

## Verification performed

Machine-checked twice (generator + independent re-read): 136 lines; alert_ids
unique and in item order; every evidence range inside
`context_start_line..context_end_line` and covering the alert `line` (stricter
than the required "at least one"); evidence `path` equals `file_path`; TP/FP
have ≥1 evidence and empty `missing_evidence`; the abstain has ≥1
`missing_evidence` and `next_action.kind = needs_context`; all notes/limits
within the schema caps.

## Caveats

- Credential values are redacted in the dossier; PEM/test-key labels rest on
  path and surrounding context per ADDENDUM A.
- guzzle/symfony-console Dockerfile FP rests on judging those images as test
  scaffolds (not shipped deployments); an adjudicator that counts repo-root
  Dockerfiles as deployment manifests would flip those 8 labels.
- The 11 opengrep weak-crypto TPs are recorded at medium confidence and
  flagged for the post-v1.1 audit required by CODEBOOK §4.1 rule 2.
