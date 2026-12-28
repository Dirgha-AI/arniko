# 0037. A weak-crypto finding is excluded only when the context shows a non-security role

- **Status:** Accepted
- **Date:** 2026-12-28
- **Governs:** `src/triage/cryptoRole.ts`, `src/triage/index.ts`, `src/cli.ts`, `src/ci/scan.ts`, `rules/first-party/javascript.yml`
- **Decision owner:** Department 3 — Rules and detection

## Context

A weak primitive is a CWE-327 weakness only in a security-relevant role. MD5, SHA-1, DES, 3DES, RC4 and ECB are the primitives here.

The first-party weak-crypto rules match the call site. They cannot tell a password derivation from a cache filename. They also cannot tell a WebSocket Accept identifier from a keyed HMAC or a protocol checksum.

The 220-site clean silver set (3-pass Kimi consensus) has 29 decisive CWE-327 sites. The Kimi audit labelled 14 true positives and 15 false positives. The 15 false positives split into six groups. WebSocket Accept identifiers account for 6.

Keyed HMAC-SHA1 accounts for 3. S3 `Content-MD5` and `rawfilemd5` checksums account for 3.

A DEX header signature, a SAML artifact handle and a content-change hash account for one each.

The 14 true positives split into five groups. Password derivation accounts for 4. VNC DES authentication and confidentiality account for 3.

Request signing and integrity comparisons account for 4. A security-decision cache key and PII pseudonymisation account for one each.

`arniko.weak-crypto.hash.javascript` also matched `createHmac("sha1"|"md5")`. A keyed MAC is not broken by bare-hash collision attacks. Pruning the rule (SANC-342) removes 10 of the 15 false positives. It also removes 4 verified true positives: request-sign MD5, `oauth_body_hash` SHA-1, the security-decision cache key and PII pseudonymisation MD5.

The 32- and 101-repository corpora had no true positive for the rule. The silver-set rubric puts construction and role before primitive name. The role, not the primitive, is the decision.

## Decision

`src/triage/cryptoRole.ts` classifies the role from the source around a weak-crypto finding. It excludes the finding as `not_applicable` with the `crypto-role` exclusion only for a non-security role. The non-security roles are keyed HMAC, WebSocket Accept identifier, protocol checksum header, format header self-check and SAML artifact handle. They also include cache filename, query hash, lookup key, URL identifier, MIME boundary and email Content-ID.

Upload metadata checksum, documented content-change detection and cipher-enumeration tool complete the list.

A security role stays reported. The security roles are password derivation, session token, signature and integrity comparison against a trusted value. They also include weak cipher, TLS/DTLS algorithm switch, security-decision cache key and PII pseudonymisation. An undecided context also stays reported.

`arniko scan` and `arniko ci` apply the filter after the test-path filter. `arniko.weak-crypto.hash.javascript` is restored without the `createHmac` patterns, behind the filter.

## Consequences

- A weak-crypto finding in a non-security role is `not_applicable` with the `crypto-role` exclusion named. The count is visible and re-derivable.
- A finding whose source cannot be read stays reported. A finding whose role the context does not decide also stays reported. The filter never turns an undecided alert into a silent dismissal.
- The filter reads the source file at the finding's path. Image and remote targets have no local tree, so their weak-crypto findings are unchanged.
- It costs a maintained list of role patterns per language. A non-security idiom not in the list stays reported until the pattern is added.

## What would reverse this

A labelled set where the filter suppresses security-relevant findings. Also a set where the role patterns stop matching the languages' idioms and the exclusions are mostly wrong.
