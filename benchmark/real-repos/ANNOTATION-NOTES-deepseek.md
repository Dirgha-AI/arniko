# Annotation notes — DeepSeek reviewer C

**Task:** independent labelling of all 136 alerts in `annotation-items.jsonl` for the real-repository precision study.
**Output:** `judgments-deepseek.jsonl` (136 records, one per `alert_id`, in item order).
**Inputs read:** `REVIEWER-INSTRUCTIONS.md`, `CODEBOOK.md` (v1.1), `ADDENDUM.md`, `annotation-items.jsonl`. I did not read any other reviewer's output file.

## Summary counts

| Label | Count |
|---|---:|
| `true_positive` | 20 |
| `false_positive` | 116 |
| `abstain` | 0 |

Confidence: 112 `high`, 24 `medium`, 0 `low`.
Verified CWE on TPs: `CWE-327` × 12, `CWE-502` × 4; the 4 IaC TPs have `verified_cwe: null` (no CWE claimed).

By scanner:

| Scanner | TP | FP |
|---|---:|---:|
| `arniko-secrets` | 0 | 61 |
| `arniko-iac` | 4 | 8 |
| `opengrep` | 16 | 47 |

## Method

I applied CODEBOOK §3 in order: resolve the alert at the cited line, identify the claimed class, find source/sink or the credential/misconfiguration, check mitigations, check the CWE family, and write positive evidence. For weak crypto I applied the §4.1 purpose matrix; for `arniko-secrets` and `arniko-iac` I applied ADDENDUM §A/§B. The scanner's `state` was treated as context only, never as the label.

Where the supplied context window did not settle a question, I read the pinned snapshot file from the public repository at the item's `commit_sha` (allowed by CODEBOOK §3 step 3: "the pinned snapshot and the allowed read-only evidence"). Evidence citations in the JSONL always stay inside the item's `context_start_line`..`context_end_line` and always cover the alert line.

## True positives (20)

### IaC — black `Dockerfile` (4, high)
`ARNIKO_DOCKER_HEALTHCHECK`, `ARNIKO_DOCKER_LAST_USER_NOT_ROOT`, `ARNIKO_DOCKER_NO_APT`, `ARNIKO_DOCKER_USER_DECLARED`.
Black's root `Dockerfile` is the shipping image build (builds the wheel, installs black, `CMD ["/opt/venv/bin/black"]`). It has no `HEALTHCHECK`, no `USER` (runs as root), and line 8 uses `apt update && apt install`. All four conditions named by the checks are present; ADDENDUM §B → TP.

### Weak crypto — protocol/spec-mandated or library-exposed weak digest (12, all medium per §4.1 rule 2)
- **commons-io** `MessageDigestCalculatingInputStream.java:198` — `getDefaultMessageDigest()` returns `MessageDigest.getInstance("MD5")`; `DEFAULT_ALGORITHM = "MD5"` (line 175), the public deprecated constructor (lines 218–221) and the Builder default (lines 77–84) use it. The class computes a digest/signature over a stream and exposes MD5 as the default; §4.1 caller-selectable digesting exposed by a library → TP `CWE-327`, medium.
- **composer** `TlsHelper.php:144` — `getCertificateFingerprint()` computes `hash('sha1', $der)` over the certificate public key DER; the docblock (lines 91–99) calls it "Get the certificate pin" (HPKP-style). Security-relevant certificate-pin digest exposed by a public library method → TP `CWE-327`, medium.
- **flask** `sessions.py:281` — `_lazy_sha1` returns `hashlib.sha1(string)` and `SecureCookieSessionInterface.digest_method` defaults to it (lines 292–293) for signing session cookies via itsdangerous. Security-relevant signing role → TP `CWE-327`, medium.
- **httpcomponents-client** `Http1UpgradeProtocol.java:406` and `WebSocketHandshake.java:75` — SHA-1 of `key + RFC 6455 GUID` for `Sec-WebSocket-Accept`; RFC 6455 mandates SHA-1 for the WebSocket handshake accept key. Protocol-mandated handshake verification/signing → TP `CWE-327`, medium (2 alerts).
- **httpcomponents-client** `NTLMEngineImpl.java:604, 844, 1828` — `Cipher.getInstance("RC4")` (twice) and `MessageDigest.getInstance("MD5")` in the NTLM implementation. NTLM is a challenge-response authentication protocol that mandates RC4/MD5; protocol-mandated credential authentication → TP `CWE-327`, medium (3 alerts).
- **httpx** `_auth.py:309` — `_get_client_nonce` returns `hashlib.sha1(s).hexdigest()[:16]` for the Digest auth client nonce; the cnonce is used in the Digest HA1/response computation (lines 270–276). Challenge-response auth path → TP `CWE-327`, medium.
- **requests** `auth.py:179, 187, 237` — `hashlib.md5` (MD5/MD5-SESS branch), `hashlib.sha1` (legacy SHA branch), and `hashlib.sha1` for the Digest cnonce. HTTP Digest challenge-response auth path; `usedforsecurity=False` is a FIPS flag, not a mitigation → TP `CWE-327`, medium (3 alerts).

### Deserialization — public library APIs that directly unpickle caller-supplied data (4, medium)
- **black** `src/blib2to3/pgen2/grammar.py:124, 129` — public `Grammar.load(filename)` opens a caller-supplied file and calls `pickle.load(f)`; public `Grammar.loads(pkl)` calls `pickle.loads(pkl)` on caller-supplied bytes. The library exposes the unsafe deserialization primitive itself (§2.2.1) → TP `CWE-502`, medium (2 alerts).
- **jinja** `src/jinja2/bccache.py:71, 77` — public `Bucket.load_bytecode(f)` calls `pickle.load(f)` then `marshal.load(f)`; public `Bucket.bytecode_from_string(string)` (lines 90–92) feeds caller-supplied bytes into it, and `MemcachedBytecodeCache` (verified in the pinned snapshot) feeds network cache values to `bytecode_from_string`. The library exposes the unsafe deserialization primitive (§2.2.1) → TP `CWE-502`, medium (2 alerts).

## Notable false positives

### Secrets (61 FP)
All `arniko-secrets` alerts are FP under ADDENDUM §A:
- **Test fixtures** (most): private keys under `tests/`, `testdata/`, `_fixture/`, `test-CA/`, `test/support/`, `httpclient5-testing/src/test/resources/`; GitHub/Adyen/basic-auth/database-URI test values in `tests/` and data providers (axios, composer, guzzle, httpx, requests, resque, httpcomponents-client).
- **Documentation samples**: axios `CHANGELOG.md:421` (placeholder example URL), httpx `_urls.py:17` (docstring example).
- **Placeholders/benchmark values**: axios `scripts/benchmark-merge-config.js` (`'X-Token': 'default'`, `'x-token': 'request'`).
- **Regex false positives on certificates/base64**: httpcomponents-client `CertificatesToPlayWith.java:544` and `test-CA/ca-cert.pem:9`, requests `tests/certs/mtls/client/client.pem:16` — the Adyen regex matched base64 certificate bytes, not an API key.

### IaC (8 FP)
- **guzzle `Dockerfile`** (4, medium): the file builds a test project (`composer init --name=guzzlehttp/test --description="Simple project for testing Guzzle scripts"`); it is a test harness, not a shipping/deployment manifest. ADDENDUM §B FP for a test fixture/example that does not ship.
- **symfony-console `Tests/shell-completion/Dockerfile`** (4, high): line 8 says "Image used to run the shell completion tests locally, see docker.sh"; test-only Dockerfile.

### Weak crypto (non-security hashes) (FP)
- **bottle** `bottle.py:2803` — SHA-1 over file stats for an HTTP `ETag` cache validator; non-security checksum.
- **composer** `AutoloadGenerator.php:1406`, `FileDownloader.php:131,517`, `ArchiveManager.php:99`, `Locker.php:75,134`, `PathRepository.php:186`, `ComposerMirror.php:31,33` — MD5/SHA-1 for autoload identifiers, cache keys, temp filenames, archive filename parts, lockfile content hashes, path-repo dist references, mirror URL normalization; all non-security identifiers/checksums.
- **jinja** `bccache.py:152,161`, `loaders.py:653` — SHA-1 for template cache keys, source staleness checksum, and template module names; non-security.
- **redis-rb** `lib/redis/hash_ring.rb:70` — MD5 for consistent-hash ring node selection; non-security.
- **php-parser** `tools/fuzzing/generateCorpus.php:26` — MD5 for a fuzzing corpus filename; non-security.

### Deserialization (FP)
- **black** `action/main.py:55`, `files.py:28,160` — `tomllib.load` (safe stdlib TOML parser); `schema.py:15` — `json.load` (safe JSON parser). The rule pattern `$YAML.load($S)` misfired on `.load()`.
- **black** `cache.py:75` — `pickle.load` of black's own local cache file in the user cache dir (`user_cache_dir("black")` / `BLACK_CACHE_DIR`), written by `Cache.write`; trusted local application-data path (§2.1).
- **black** `driver.py:257` — `Grammar.load(gp)` on the local grammar pickle generated by the library from `Grammar.txt`; trusted local build/cache artifact.
- **bottle** `bottle.py:1184, 3019` — `pickle.loads` only after HMAC-SHA256 verification with the server secret and constant-time compare (`get_cookie` lines 1182–1183; `cookie_decode` lines 3017–3018); effective integrity mitigation.
- **jinja** `idtracking.py:245, 248` — `self.symbols.load(node.name)` is a symbol-table lookup; rule pattern `$YAML.load` misfired.
- **sinatra** `sinatra-contrib/lib/sinatra/config_file.rb:126` — `YAML.unsafe_load` on a local config file read via `Dir.glob(pattern)` from developer-supplied `config_file` paths; no request data reaches it.

### Path traversal (FP)
- **cjson** `fuzzing/afl.c:37`, `fuzzing/fuzz_main.c:21` — fuzzing harnesses; path comes from operator CLI `argv[1]`; test-only.
- **express** `examples/downloads/index.js:27` — example app; `res.download(req.params.file.join('/'), { root: FILES_DIR })` uses Express's `root` containment (rejects `..`/absolute paths outside `FILES_DIR`).
- **php-parser** `bin/php-parse:52` — CLI tool; `$files` from `parseArgs($argv)` (operator CLI args, §2.1). `test_old/run.php:168` — test runner script iterating a CLI-specified directory; test-only. `tools/fuzzing/generateCorpus.php:27` — fuzzing corpus generator; `$corpusDir` from `$argv[1]` and filename is `md5($input).txt`.
- **sinatra** `lib/sinatra/base.rb:2026` — development-only route builds `filename = __dir__ + "/images/#{params[:image].to_i}.png"`; `to_i` yields an integer, so no traversal.

### Buffer overflow (FP)
- **cjson** `cJSON.c:127` — `sprintf(version, "%i.%i.%i", 1, 7, 19)` into `static char version[15]`; all arguments are compile-time constants, 6 chars + NUL < 15.

### Weak random (FP)
- **commons-lang** `RandomStringUtils.java:1062` — the rule pattern `$CLS.random()` matched a private helper accessor `randomUtils().random()`. In the pinned snapshot `RandomStringUtils` defaults to `SecureRandom` (`secure()`) and `insecure()` is explicitly opt-in; no weak generator is used by default.
- **httpcomponents-client** `AsyncRandomHandler.java:129,231`, `RandomHandler.java:122,246` — `Math.random()` in `httpclient5-testing` test-support handlers generating random test response lengths/payloads; not security values, test-only module.

### Hardcoded credentials (FP)
- **axios** `scripts/benchmark-merge-config.js:42,44` — benchmark placeholder header values.
- **commons-lang** `SystemProperties.java:399` — `JAVA_NET_SOCKS_PASSWORD = "java.net.socks.password"` is a system property name, not a password.
- **composer** `Bitbucket.php:38` — OAuth token endpoint URL constant; `GitHub.php:26` — token regex constant.
- **express** `examples/auth/index.js:50` — example app with placeholder password `'foobar'`.
- **httpcomponents-client** `HttpClientContext.java:127` — `USER_TOKEN = "http.user-token"` is a context attribute name, not a token.

## Ambiguities and notes for adjudication

1. **commons-io MD5 default (TP medium).** The class is a general-purpose checksum stream and the caller can set SHA-512; I treated the MD5 default in a public digest/signature-calculating class as §4.1 caller-selectable digesting exposed by a library. A reviewer could instead treat it as a non-security checksum utility (FP).
2. **composer `TlsHelper::getCertificateFingerprint` (TP medium).** The class is deprecated and has no internal callers in the pinned snapshot (verified `TlsHelperTest.php` only tests host/name helpers), but the public method computes a SHA-1 certificate pin; §2.2.1 says the public API is the reachability evidence. A reviewer could treat it as a display/identifier fingerprint (FP).
3. **httpx/requests cnonce SHA-1 (TP medium).** The cnonce is derived from `os.urandom(8)` + time + nonce + count; SHA-1's collision weakness does not weaken nonce unpredictability, but the computation is in the Digest challenge-response auth path and §4.1 row 1 treats protocol-mandated challenge-response digests as TP. A reviewer could treat it as non-security mixing (FP).
4. **black `Grammar.load/loads` and jinja `Bucket.bytecode_from_string` (TP medium).** I applied §2.2.1 because the public methods directly unpickle caller-supplied file/bytes. A reviewer could instead treat the only intended source as the library's own local cache/grammar data (FP) or as caller-dependent misuse (abstain, §2.2.2). The black `Cache.read` and `load_grammar` call sites are FP on reachability because their data is the library's own local cache/grammar pickle.
5. **guzzle `Dockerfile` (FP medium).** Root-level Dockerfile, but its own description says it is a test project for testing Guzzle scripts and it is not referenced by the Makefile or CI; I treated it as a test harness under ADDENDUM §B. A reviewer could treat a root Dockerfile as a shipping manifest (TP).
6. **No abstains.** Every item could be resolved from the supplied context or the pinned snapshot. The closest candidates were the library deserialization APIs (resolved as TP under §2.2.1) and the guzzle Dockerfile (resolved as a test harness from its own description). No item required an external caller/framework flow that the snapshot could not show.
