# Annotation notes — reviewer A (Kimi)

## Counts

| Scanner | Total | True positive | False positive | Abstain |
|---|---:|---:|---:|---:|
| `opengrep` | 63 | 10 | 44 | 9 |
| `arniko-secrets` | 61 | 0 | 61 | 0 |
| `arniko-iac` | 12 | 12 | 0 | 0 |
| **Total** | **136** | **22** | **105** | **9** |

Confidence: 115 high, 21 medium. Protocol/default-selection weak-crypto positives use medium confidence per CODEBOOK.md §4.1.

## Main ambiguity themes

- **Secret provenance over string shape.** Credential-like URL values are synthetic parser, redaction and loopback-server test data. PEM private keys under test-data paths are also negative under the addendum's public/test-key rule; this does not imply that private keys in such paths are universally safe. Adyen-key matches embedded in base64 certificates are pattern coincidences, not API credentials. Property names, token grammars and endpoint identifiers are not credential values. No live-credential probes were performed.
- **Weak crypto follows its actual use.** Cache names, content identifiers, corpus filenames, routing keys and non-security nonce formatting were rejected. WebSocket handshake SHA-1, NTLM RC4/MD5, HTTP Digest MD5/SHA-1 and Flask signed-session SHA-1 were accepted using the codebook's protocol/security-role matrix. Deprecated MD5 as a library signature default and SHA-1 public-key fingerprinting were also accepted, at medium confidence. Non-authentication random test payload generation is not a security RNG use.
- **Deserialization sink versus caller trust.** Data-only `tomllib` and `json.load`, and Jinja `Symbols.load` AST bookkeeping, are not unsafe object deserialization. Bottle cookie pickle operations occur after keyed-HMAC verification. Black grammar/cache loads, Jinja bytecode streams and Sinatra configuration-file YAML remain abstentions: the excerpts do not establish the missing caller, file-writer or cache-backend trust boundary. Merely catching deserialization exceptions or comparing checksums was not treated as provenance validation.
- **Caller-controlled paths are not automatically traversal.** Local fuzz/parser/corpus utilities intentionally process operator-selected files; no protected file root is present. Express's download call supplies a fixed root, and Sinatra's image parameter is converted to an integer. Conversely, these observations were not generalized into assumptions about unseen framework callers.
- **Concrete bounds beat generic unbounded APIs.** The cJSON version buffer uses a compile-time version tuple fixed by the adjacent header-consistency guard, so it fits the destination.
- **IaC findings are file-level conditions.** Complete Dockerfiles were checked for the actual `HEALTHCHECK`, `USER`, `apt` and `latest`-tag conditions. Local/test-image purpose does not negate a real configuration condition in an operational Dockerfile; no assertion is made about exposure or deployment of a particular built image.
- **Unresolved library defaults.** The `RandomStringUtils` delegation alone does not show which `RandomUtils` implementation is selected or whether a security-sensitive caller uses the returned values, so it is an abstention rather than a guessed RNG verdict.

Validation checked 136 JSON objects in input order, unique and complete alert-ID coverage, exact fields, all evidence paths/ranges and alert-line coverage, actual presence of every cited line in the supplied excerpt, positive evidence for every binary label, and abstention-specific missing evidence and next actions.
