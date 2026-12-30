/**
 * Crypto-role context filter for weak-cryptography (CWE-327) findings.
 *
 * A weak primitive (MD5, SHA-1, DES, 3DES, RC4, ECB) is a CWE-327 weakness only
 * when it is used in a security-relevant role: authentication, password
 * storage or derivation, signatures, integrity decisions, confidentiality,
 * session or protocol security. The same primitive in a non-security role — a
 * checksum, a cache key, a protocol handshake identifier, a keyed HMAC, a
 * format header — is not a weakness, and a rule that matches the call site
 * cannot tell the two apart from the call alone.
 *
 * This module reads the source around the finding and classifies the role
 * deterministically, following the gold-set rubric's CWE-327 rule
 * ("construction and role before primitive name"):
 *
 * - **non_security** (excluded): keyed HMAC (HMAC-SHA1/MD5, HOTP/TOTP HMAC,
 *   hand-rolled ipad/opad HMAC); the protocol-mandated WebSocket Accept
 *   handshake identifier (SHA-1 over key + GUID); protocol-required checksum
 *   headers (Content-MD5, rawfilemd5); a format-mandated structural signature
 *   or self-consistency header check; SAML artifact SourceID / message handle;
 *   non-security identifiers (cache filename, query hash, DB/dict lookup key,
 *   URL identifier, MIME boundary, email Content-ID, upload metadata checksum,
 *   documented content-change detection); a reverse-engineering tool
 *   enumerating cipher candidates.
 * - **security** (kept): password or credential derivation; session token
 *   generation; request or message signing; integrity comparison against a
 *   trusted, pinned or expected value; a weak cipher protecting confidentiality
 *   or authentication; a weak digest exposed in a TLS/DTLS protocol-security
 *   algorithm switch; a cache key whose hit controls a security verdict; PII
 *   pseudonymisation with a deterministic weak hash.
 * - **unknown** (kept): no decisive role signal in the shown context.
 *
 * Only positive evidence of a non-security role excludes a finding. A role the
 * context does not decide stays reported, so the filter never turns an
 * undecided alert into a silent dismissal.
 */

import { closeSync, fstatSync, openSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, isAbsolute, relative, resolve } from 'node:path';

/** The exclusion ref a weak-crypto finding in a non-security role carries. */
export const CRYPTO_ROLE_EXCLUSION = 'crypto-role';

export type CryptoRole = 'security' | 'non_security' | 'unknown';

export interface CryptoRoleVerdict {
  role: CryptoRole;
  category: string;
  reason: string;
}

/** A finding that carries a location and may already be excluded. */
export interface CryptoRoleCandidate {
  file?: string;
  line?: number;
  rule?: string;
  ruleId?: string;
  cwe?: string;
  message?: string;
  exclusion?: unknown;
  proof?: unknown;
}

/** The source lines around a finding, with the alert line's index. */
export interface CryptoSourceContext {
  lines: readonly string[];
  alertIndex: number;
  file?: string;
}

const WS_GUID = '258eafa5-e914-47da-95ca-c5ab0dc85b11';

const CIPHER_RE =
  /(createcipheriv|createdecipheriv|createcipher\(|createdecipher\(|cipher\.getinstance|des\.new\(|des3\.new\(|arc4\.new\(|openssl::cipher\.new|des_set_key|evp_des|evp_rc4|des\.create\(|tripledes|rc2\.create|secretkeyspec|keygenerator\.getinstance|new des\(|new tripledes|blowfish)/i;

const HMAC_ALERT_RE = /(createhmac\s*\(|hmac\.new\s*\(|hmacsha1|hmac_sha1|hmac-sha1|hmacsha256|hmac\.digest|hmac_init|hmac_update|hmac_final|hmac_ctx)/i;
const HMAC_BLOCK_RE = /(k_ipad|k_opad|cram.?md5)/i;

const PASSWORD_NAME_RE =
  /(password|passwd|md5_?crypt|pbkdf|bcrypt|argon|vbulletin|joomla|django_sha1|getencryptedstring|md5digest\.encode|cram.?md5|mysql_passwd|mysql_old_passwd|django_md5|django_pbkdf|phpass|oscommerce|hash_password|password_hash)/i;
const PASSWORD_NEAR_RE = /(password|passwd|\bsalt\b|\$salt\b|getbytes\(password\)|getbytes\(salt\))/i;

const SESSION_RE = /(session_?id|session\b|setcookie|csrf|xsrf)/i;
const RANDOM_INPUT_RE = /(uniqid|mt_rand|random|rand\(|time\(|getmypid|uuid|secrets\.|token_hex|randombytes)/i;

const SIGN_RE =
  /(\.sign\b|params\.sign|['"]sign['"]|oauth_body_hash|oauth|securitykey|security_key|x-signature|signature\s*[:=]|csr\.sign|sign\(|hmac_sign|request_sign|api_sign|signbase|signed\s+(?:variable|url)|url.*signed)/i;

const TRUSTED_RE =
  /(trusted|expected|pinned|\bpin\b|fingerprint|approved|caller\[|small\[|image_checksum|checksum_verification|verify_checksum|verify_sha|verify_digest|matches\s+the\s+hub|doesn't match its pin|does not match)/i;

const PROTOCOL_CHECKSUM_RE = /(content[-_]?md5|rawfilemd5|contentmd5|content_md5)/i;

const FORMAT_HEADER_RE =
  /(header\.signature|this\.header|readuint|signatureok|checksumok|signature-mismatch|checksum-mismatch|dex_format|dex_limits|apk_dex|zip.*header|elf.*header|pe.*header|magic_number)/i;

const SAML_RE =
  /(create_artifact|artifact_typecode|saml_art|self\.artifact\[|sourceid\s*=\s*sha1|message_handle\s*=\s*sha1)/i;

const CACHE_PATH_RE =
  /((?:file_exists|file_put_contents|file_get_contents|readfile|writefile|mkdir|path\.join|os\.path\.join)\s*\([^;\n]*(?:md5|sha1)\s*\(|['"]\/['"]\s*\.\s*(?:md5|sha1)\s*\(|(?:md5|sha1)\s*\([^)]*\)\s*\.\s*['"]\/|(?:cache_?dir|cache_?key|etag)\b)/i;

const LOOKUP_KEY_RE = /(\{\s*["'][a-z0-9_]*_?key["']\s*:|\.find\s*\(\s*\{|\.findone\s*\(\s*\{|name_id_key|lookup)/i;

const URL_ID_RE = /(gravatar\.com\/avatar|defaulturlprefix|urlprefix)/i;

const BOUNDARY_RE = /(boundary|_boundary)/i;

const CONTENT_ID_RE = /(@phpmailer|content-id|\bcid\b|message-id)/i;

const UPLOAD_META_RE = /(upload_part_finish|rawfilemd5|cdnupload|uploadurl|getuploadurl|"md5"\s*:)/i;

const CONTENT_CHANGE_RE =
  /(content[- ]change|delta hash|delta hashing|cryptographic strength is not required|non[- ]security|not security|not a security|for caching|cache key|checksum only|etag|fingerprint only|not used for security)/i;

const ANALYSIS_RE =
  /(unpack|reverselab|reverse_?engineer|crack|brute|enumerat|cipher_specs|add\(\s*["']arc4|add\(\s*["']des|for label, maker)/i;

const SECURITY_CACHE_RE =
  /(scaninstructions|judgeinstructions|flagged|verdict|security|scan_?result|policy|trust|risk|malware|injection|prompt)/i;

const PII_RE = /(deleteaccount|deleted_|pseudonym|user\.email|user\.name|email\.tolowercase|anonymi[sz])/i;

const TLS_DIGEST_RE =
  /((?:tls|dtls|ssl)[_ ]?(?:v?\d|cipher|version|protocol|algorithm|suite|handshake|context|method|_ctx)|cipher_?suite|algorithm\)\s*digest|case\s+sha1|case\s+md5|ssl_?ctx|tls_?ctx|gnutls)/i;

const FUNC_START_RE =
  /^\s*(?:export\s+)?(?:async\s+)?(?:public\s+|private\s+|protected\s+|static\s+|final\s+|override\s+)*(?:def\s+\w+|function\s+\w+|func\s+(?:\([^)]*\)\s*)?\w+|fn\s+\w+|(?:[\w<>[\],.?]+\s+)+\w+\s*\([^;]*\)\s*(?:throws\s+[\w, ]+)?\{?|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?function)/;

const DECLARATION_RE =
  /^\s*(def |function |func |fn |public |private |protected |class |export |const |let |var |@)/;

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/**
 * The function or method enclosing `alertIndex`, as `[start, end]` line indices.
 *
 * A window around the alert is not enough: a neighbouring function can hold a
 * keyed HMAC or a password variable that has nothing to do with this call. The
 * block is found by indentation and brace balance, and falls back to a ±14-line
 * window when no declaration is recognised.
 */
export function enclosingBlock(lines: readonly string[], alertIndex: number): [number, number] {
  const n = lines.length;
  if (n === 0) return [0, 0];
  const alert = Math.max(0, Math.min(n - 1, alertIndex));
  const alertIndent = indentOf(lines[alert] ?? '');
  let start = Math.max(0, alert - 14);
  for (let i = alert; i >= Math.max(0, alert - 80); i--) {
    const line = lines[i] ?? '';
    if (line.trim() === '') continue;
    if (FUNC_START_RE.test(line) && indentOf(line) < alertIndent + 1 && /(\bdef\b|\bfunction\b|\bfunc\b|\bfn\b|=>|\{|\bclass\b)/.test(line)) {
      start = i;
      break;
    }
  }
  const startIndent = indentOf(lines[start] ?? '');
  let end = Math.min(n - 1, alert + 14);
  let depth = 0;
  for (let i = start; i < n; i++) {
    const line = lines[i] ?? '';
    depth += (line.match(/\{/g)?.length ?? 0) - (line.match(/\}/g)?.length ?? 0);
    if (i > alert) {
      if (depth <= 0 && line.trim().endsWith('}') && i > start) {
        end = i;
        break;
      }
      if (line.trim() !== '' && indentOf(line) <= startIndent && DECLARATION_RE.test(line)) {
        end = i - 1;
        break;
      }
    }
    end = i;
  }
  return [start, Math.max(start, end)];
}

function has(re: RegExp, text: string): boolean {
  return re.test(text);
}

/**
 * Classify the role of the weak primitive at `alertIndex`.
 *
 * Order: specific non-security constructions first (keyed HMAC, WebSocket
 * Accept, protocol checksum, format header, SAML artifact, analysis tool),
 * then the explicit security roles, then the loose non-security roles. A
 * specific construction wins over a generic security word (an HMAC call named
 * `computedSignature` is still a keyed MAC); an explicit security role wins
 * over a loose non-security word (a security-decision cache key named
 * `cacheKey` is still a security cache key). Returns `unknown` when nothing
 * decisive is shown.
 */
export function classifyCryptoRole(context: CryptoSourceContext): CryptoRoleVerdict {
  const { lines, alertIndex } = context;
  const alert = lines[alertIndex] ?? '';
  const al = alert.toLowerCase();
  const lo = Math.max(0, alertIndex - 14);
  const hi = Math.min(lines.length, alertIndex + 15);
  const window = lines.slice(lo, hi).join('\n');
  const filePath = (context.file ?? '').toLowerCase();
  const [b0, b1] = enclosingBlock(lines, alertIndex);
  const block = lines.slice(b0, b1 + 1).join('\n');
  const near = lines.slice(Math.max(0, alertIndex - 4), Math.min(lines.length, alertIndex + 5)).join('\n');
  const ctx = `${context.file ?? ''}\n${window}`;
  const weakHash = /(md5|sha1|sha-1)/.test(al);
  const compared = /(===|==|!=|!==)/.test(alert);

  // ---------- specific non-security constructions ----------
  // keyed MAC (HMAC): the alert is an HMAC call, or the block is a hand-rolled HMAC
  if (has(HMAC_ALERT_RE, alert) || has(HMAC_BLOCK_RE, block)) {
    return {
      role: 'non_security',
      category: 'hmac_keyed_mac',
      reason: 'keyed HMAC construction (HMAC-SHA1/MD5 is not broken by bare-hash collision attacks)',
    };
  }
  if (has(/insecure\.(sha1|md5)\s*\(\)/i, alert) && (has(/(otp|hotp|totp|hmac|generate\s*\()/i, ctx) || filePath.includes('otp'))) {
    return {
      role: 'non_security',
      category: 'hmac_keyed_mac',
      reason: 'Insecure.SHA1()/MD5() inside a keyed HOTP/TOTP HMAC construction',
    };
  }

  // protocol-mandated WebSocket Accept: GUID in the block, WS identifiers, or a WS module
  if (
    block.toLowerCase().includes(WS_GUID) ||
    has(
      /(ws_guid|magicstring|websocketaccept|genacceptkey|sec-websocket-accept|websocket handshake|websocket_handshake|websocket13clienthandshake|websockethandshake|websocket accept|accept key mismatch)/i,
      ctx
    )
  ) {
    return {
      role: 'non_security',
      category: 'websocket_accept',
      reason: 'protocol-mandated WebSocket Accept handshake identifier (SHA-1 over key + GUID)',
    };
  }
  if (has(/websocket|binding-ws|\/ws\/|wsclient|wsserver|ws\.ts/i, filePath) && has(/sha-?1|sha1/i, al)) {
    return {
      role: 'non_security',
      category: 'websocket_accept',
      reason: 'SHA-1 in a WebSocket handshake module (protocol identifier)',
    };
  }

  // protocol-required checksum header
  if (has(PROTOCOL_CHECKSUM_RE, alert) || has(PROTOCOL_CHECKSUM_RE, window)) {
    return {
      role: 'non_security',
      category: 'protocol_checksum',
      reason: 'protocol-required Content-MD5 / rawfilemd5 compatibility checksum',
    };
  }

  // format-mandated structural signature
  if (has(FORMAT_HEADER_RE, window) && compared) {
    return {
      role: 'non_security',
      category: 'format_header',
      reason: 'format-mandated structural signature / self-consistency check of the parsed header',
    };
  }

  // SAML artifact SourceID / message handle
  if (has(SAML_RE, window) || has(SAML_RE, alert)) {
    return {
      role: 'non_security',
      category: 'saml_artifact',
      reason: 'SAML artifact SourceID / message handle (lookup identifier, not a signature)',
    };
  }

  // reverse-engineering tool enumerating cipher candidates (not protecting data)
  if (has(ANALYSIS_RE, window) && has(/arc4|des|3des|rc4/i, al)) {
    return {
      role: 'non_security',
      category: 'analysis_tool',
      reason: 'reverse-engineering tool enumerating cipher candidates, not protecting data',
    };
  }

  // ---------- explicit security roles ----------
  // weak cipher
  if (has(CIPHER_RE, alert)) {
    return {
      role: 'security',
      category: 'weak_cipher',
      reason: 'weak cipher (DES/3DES/RC4/ECB) protecting confidentiality or authentication',
    };
  }

  // password / credential derivation
  if (has(PASSWORD_NAME_RE, ctx) || (has(PASSWORD_NEAR_RE, near) && weakHash)) {
    return {
      role: 'security',
      category: 'password_kdf',
      reason: 'password / credential derivation with a weak hash',
    };
  }

  // integrity comparison against a trusted value
  if (has(TRUSTED_RE, window) && has(/==|!=|===|!==|\bin\b/, window)) {
    return {
      role: 'security',
      category: 'integrity_check',
      reason: 'weak hash compared against a trusted / pinned / expected value',
    };
  }

  // security-decision cache key
  if (has(SECURITY_CACHE_RE, window) && has(/cache|hit|readcache|writecache/i, window)) {
    return {
      role: 'security',
      category: 'security_cache_key',
      reason: 'cache key whose hit controls a security scan verdict',
    };
  }

  // signature / request signing
  if (has(SIGN_RE, window)) {
    return {
      role: 'security',
      category: 'signature',
      reason: 'request / message signature or signing parameter built from a weak hash',
    };
  }

  // session token
  if (has(SESSION_RE, window) && has(RANDOM_INPUT_RE, window)) {
    return {
      role: 'security',
      category: 'session_token',
      reason: 'session token generated from a weak hash',
    };
  }

  // protocol-security algorithm registration (TLS/DTLS)
  if (has(TLS_DIGEST_RE, ctx) && weakHash) {
    return {
      role: 'security',
      category: 'protocol_security',
      reason: 'weak digest exposed in a TLS/DTLS protocol-security algorithm switch',
    };
  }

  // PII pseudonymisation
  if (has(PII_RE, window)) {
    return {
      role: 'security',
      category: 'pii_pseudonym',
      reason: 'deterministic weak hash used to pseudonymise PII',
    };
  }

  // ---------- loose non-security roles ----------
  // content-change / delta detection (docstring)
  if (has(CONTENT_CHANGE_RE, window) && weakHash) {
    return {
      role: 'non_security',
      category: 'content_change_detection',
      reason: 'documented content-change / delta detection where cryptographic strength is not required',
    };
  }

  // MIME boundary / random identifier
  if (has(BOUNDARY_RE, window) && has(RANDOM_INPUT_RE, window)) {
    return {
      role: 'non_security',
      category: 'mime_boundary',
      reason: 'MIME boundary built from random/time values (identifier, not a security digest)',
    };
  }

  // email Content-ID
  if (has(CONTENT_ID_RE, window) && weakHash) {
    return {
      role: 'non_security',
      category: 'content_id',
      reason: 'email Content-ID / message identifier built from a weak hash',
    };
  }

  // URL identifier (gravatar)
  if (has(URL_ID_RE, window) && weakHash) {
    return {
      role: 'non_security',
      category: 'url_identifier',
      reason: 'URL identifier (gravatar/avatar) built from a weak hash',
    };
  }

  // cache filename / path
  if (has(CACHE_PATH_RE, window) && weakHash && !has(TRUSTED_RE, window)) {
    return {
      role: 'non_security',
      category: 'cache_filename',
      reason: 'cache filename / path component built from a weak hash',
    };
  }

  // query hash / cache key
  if (has(/gen_query_hash|query_hash|cache_key|content_hash|dedupe_key|etag/i, ctx)) {
    return {
      role: 'non_security',
      category: 'query_hash',
      reason: 'query/content hash used as a cache key',
    };
  }

  // upload metadata checksum
  if (has(UPLOAD_META_RE, window) && weakHash) {
    return {
      role: 'non_security',
      category: 'upload_metadata_checksum',
      reason: 'upload metadata checksum (protocol field, not a security decision)',
    };
  }

  // DB/dict lookup key
  if (has(LOOKUP_KEY_RE, window) && weakHash && !has(TRUSTED_RE, window)) {
    return {
      role: 'non_security',
      category: 'lookup_key',
      reason: 'lookup key in a database query / dict (identifier, not an integrity check)',
    };
  }

  return { role: 'unknown', category: 'undecided', reason: 'no decisive role signal in the shown context' };
}

/**
 * A source reader for a scan target: a directory (finding paths joined to it),
 * a single file (every finding reads that file), or an image (no local tree,
 * so nothing is read and every finding stays reported).
 */
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;

/** Opens the file once, checks it is a capped regular file, and reads that handle. */
function readCappedFile(path: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(path, 'r');
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_SOURCE_BYTES) return null;
    return readFileSync(fd, 'utf8');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** True when `candidate`'s real path stays inside `root`'s real path. */
function isContained(root: string, candidate: string): string | null {
  let realRoot: string;
  let realCandidate: string;
  try {
    realRoot = realpathSync(root);
    realCandidate = realpathSync(candidate);
  } catch {
    return null;
  }
  const rel = relative(realRoot, realCandidate);
  if (rel.length === 0 || isAbsolute(rel) || rel.split(/[\\/]/)[0] === '..') return null;
  return realCandidate;
}

/**
 * A source reader for a scan target: a directory (finding paths resolved under
 * it and containment checked on real paths), a single file (only that file is
 * read), or an image (no local tree, so nothing is read). Files are capped at
 * 4 MiB and read through one handle.
 */
export function targetSourceReader(target: string, targetKind: 'path' | 'image'): (file: string) => string | null {
  if (targetKind !== 'path') return () => null;
  const root = resolve(target);
  let singleFile = false;
  try {
    singleFile = statSync(root).isFile();
  } catch {
    return () => null;
  }
  const rootDir = singleFile ? resolve(root, '..') : root;
  const singleName = basename(root);
  return (file: string) => {
    try {
      if (singleFile) {
        // A finding in single-file mode refers to the target itself: either its
        // absolute path, its name or the path relative to its directory. Any
        // other path is a different file and is not read.
        const refersToTarget = isAbsolute(file)
          ? resolve(file) === root
          : basename(file) === singleName && resolve(rootDir, file) === root;
        if (!refersToTarget) return null;
        const real = realpathSync(root);
        return readCappedFile(real);
      }

      // Directory mode: the finding path must stay under the target root after
      // resolving symlinks, so a link inside the tree cannot read outside it.
      const candidate = isAbsolute(file) ? resolve(file) : resolve(root, file);
      const real = isContained(root, candidate);
      return real === null ? null : readCappedFile(real);
    } catch {
      return null;
    }
  };
}
/** True when the finding is a weak-cryptography finding this filter governs. */
export function isWeakCryptoFinding(finding: CryptoRoleCandidate): boolean {
  const rule = `${finding.rule ?? ''} ${finding.ruleId ?? ''}`.toLowerCase();
  if (rule.includes('weak-crypto')) return true;
  const cwe = (finding.cwe ?? '').toUpperCase();
  return cwe.includes('CWE-327') || cwe.includes('CWE-328');
}

/**
 * Mark weak-crypto findings in a demonstrably non-security role as excluded by
 * the `crypto-role` rule.
 *
 * The finding stays in the document as `not_applicable` with the exclusion
 * named, so the count is visible. A finding another rule already excluded keeps
 * that exclusion; a finding whose source cannot be read, or whose role the
 * context does not decide, stays reported.
 */
export function excludeNonSecurityCryptoFindings<T extends CryptoRoleCandidate>(
  findings: T[],
  readSource: (file: string) => string | null
): T[] {
  return findings.map((finding) => {
    if (finding.exclusion || !isWeakCryptoFinding(finding)) return finding;
    const file = finding.file;
    const line = finding.line;
    if (typeof file !== 'string' || file === '' || typeof line !== 'number' || line < 1) return finding;
    const source = readSource(file);
    if (source === null) return finding;
    const lines = source.split(/\r?\n/);
    const verdict = classifyCryptoRole({ lines, alertIndex: line - 1, file });
    if (verdict.role !== 'non_security') return finding;
    const excluded = { ...finding, exclusion: { kind: 'exclusion_rule' as const, ref: CRYPTO_ROLE_EXCLUSION } };
    // The resolver reads a proof before it reads an exclusion, so an excluded
    // finding that carried one would keep its state and the exclusion would
    // silently not apply. A proof for a finding the filter has taken out of
    // scope is no longer a claim we make.
    delete excluded.proof;
    return excluded;
  });
}
