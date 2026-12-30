/**
 * The crypto-role context filter for weak-cryptography (CWE-327) findings.
 *
 * A weak primitive is a CWE-327 weakness only in a security-relevant role. The
 * cases that matter are the two edges: a non-security use (a protocol handshake
 * identifier, a keyed HMAC, a protocol checksum, a cache key, a format header)
 * must be excluded, and a security-relevant use (password derivation, request
 * signing, an integrity comparison against a trusted value, a weak cipher) must
 * stay reported. A context that does not decide stays reported.
 */

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CRYPTO_ROLE_EXCLUSION,
  classifyCryptoRole,
  enclosingBlock,
  excludeNonSecurityCryptoFindings,
  isWeakCryptoFinding,
  targetSourceReader,
  type CryptoRoleCandidate,
} from '../../src/triage/index.js';

function classify(lines: string[], alertIndex: number, file = 'src/app.ts') {
  return classifyCryptoRole({ lines, alertIndex, file });
}

describe('classifyCryptoRole — non-security roles', () => {
  it('excludes a keyed HMAC-SHA1 construction (not a bare broken hash)', () => {
    const lines = [
      'export function verify(secret: string, body: string, header: string): boolean {',
      "  const expected = createHmac('sha1', secret).update(body).digest('base64');",
      '  return timingSafeEqual(Buffer.from(expected), Buffer.from(header));',
      '}',
    ];
    const verdict = classify(lines, 1);
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('hmac_keyed_mac');
  });

  it('excludes the protocol-mandated WebSocket Accept handshake identifier', () => {
    const lines = [
      "const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';",
      'export function websocketAccept(key: string): string {',
      "  return createHash('sha1').update(key + GUID).digest('base64');",
      '}',
    ];
    const verdict = classify(lines, 2);
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('websocket_accept');
  });

  it('excludes a protocol-required Content-MD5 checksum header', () => {
    const lines = [
      'export function addChecksum(headers: Record<string, string>, body: Buffer): void {',
      "  headers['Content-MD5'] = createHash('md5').update(body).digest('base64');",
      '}',
    ];
    const verdict = classify(lines, 1);
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('protocol_checksum');
  });

  it('excludes a format-mandated structural signature check of a parsed header', () => {
    const lines = [
      'export function parse(buffer: Buffer): void {',
      '  this.header = { signature: buffer.subarray(12, 32).toString("hex") };',
      "  this.signatureOk = createHash('sha1').update(buffer.subarray(32)).digest('hex') === this.header.signature;",
      '  if (!this.signatureOk) this.note("signature-mismatch");',
      '}',
    ];
    const verdict = classify(lines, 2);
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('format_header');
  });

  it('excludes a SAML artifact SourceID / message handle', () => {
    const lines = [
      'def create_artifact(entity_id, message_handle, endpoint_index):',
      '    sourceid = sha1(entity_id)',
      '    return base64.b64encode(ARTIFACT_TYPECODE + sourceid.digest() + message_handle)',
    ];
    const verdict = classify(lines, 1, 'src/saml/artifact.py');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('saml_artifact');
  });

  it('excludes a cache filename built from a weak hash', () => {
    const lines = [
      'public function decrement($key, $value = 1) {',
      "    if (file_exists($this->dir . '/' . md5($key))) {",
      "        $val = file_get_contents($this->dir . '/' . md5($key));",
      '    }',
      '}',
    ];
    const verdict = classify(lines, 1, 'lib/Cache.php');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('cache_filename');
  });

  it('excludes a query hash used as a cache key', () => {
    const lines = [
      'def gen_query_hash(sql):',
      '    sql = "".join(sql.split()).lower()',
      '    return hashlib.md5(sql.encode("utf-8")).hexdigest()',
    ];
    const verdict = classify(lines, 2, 'src/utils.py');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('query_hash');
  });

  it('excludes a gravatar URL identifier', () => {
    const lines = [
      'func GetAvatarURL(email string) string {',
      '    h := md5.New()',
      '    h.Write([]byte(email))',
      '    return defaultURLPrefix + hex.EncodeToString(h.Sum(nil))',
      '}',
    ];
    const verdict = classify(lines, 1, 'pkg/gravatar/gravatar.go');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('url_identifier');
  });

  it('excludes a MIME boundary built from random values', () => {
    const lines = [
      'public function getBoundary() {',
      "    $this->_boundary = '_=_swift_v4_'.time().'_'.md5(getmypid().mt_rand().uniqid('', true)).'_=_';",
      '    return $this->_boundary;',
      '}',
    ];
    const verdict = classify(lines, 1, 'lib/Mime.php');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('mime_boundary');
  });

  it('excludes an email Content-ID built from a weak hash', () => {
    const lines = [
      'function embed($url) {',
      "    $cid = md5($url) . '@phpmailer.0';",
      '    return $cid;',
      '}',
    ];
    const verdict = classify(lines, 1, 'lib/PHPMailer.php');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('content_id');
  });

  it('excludes documented content-change detection where cryptographic strength is not required', () => {
    const lines = [
      '/**',
      ' * Returns a SHA-1 hex digest of the given text.',
      ' * Used for content change detection (delta hashing) where',
      ' * cryptographic strength is not required.',
      ' */',
      'export function sha1(text: string): string {',
      "  return crypto.createHash('sha1').update(text).digest('hex');",
      '}',
    ];
    const verdict = classify(lines, 6);
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('content_change_detection');
  });

  it('excludes a database lookup key built from a weak hash', () => {
    const lines = [
      'def get_assertions_by_subject(self, name_id=None):',
      '    key = sha1(code_binary(name_id)).hexdigest()',
      '    for item in self.assertion.find({"name_id_key": key}):',
      '        yield item',
    ];
    const verdict = classify(lines, 1, 'src/saml/store.py');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('lookup_key');
  });

  it('excludes an upload metadata checksum', () => {
    const lines = [
      'def finish_part(self, chunk):',
      '    requests.post(url, json={',
      '        "upload_id": upload_id,',
      '        "md5": hashlib.md5(chunk).hexdigest(),',
      '    })',
    ];
    const verdict = classify(lines, 3, 'channel/upload.py');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('upload_metadata_checksum');
  });

  it('excludes a reverse-engineering tool enumerating cipher candidates', () => {
    const lines = [
      'def try_ciphers(data, key):',
      '    for label, maker in cipher_specs:',
      '        add("ARC4", "apply", ARC4.new(key).decrypt(data), key, b"")',
      '        errors.append(label)',
    ];
    const verdict = classify(lines, 2, 'tools/unpack_intake.py');
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('analysis_tool');
  });
});

describe('classifyCryptoRole — security roles', () => {
  it('keeps password derivation with a weak hash', () => {
    const lines = [
      'def joomla_passwd(password, salt, **kwargs):',
      '    return "%s:%s" % (md5(getBytes(password) + getBytes(salt)).hexdigest(), salt)',
    ];
    const verdict = classify(lines, 1, 'lib/hash.py');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('password_kdf');
  });

  it('keeps a request-signing parameter built from a weak hash', () => {
    const lines = [
      'function buildUrl(params) {',
      '  const keys = Object.keys(params).sort();',
      "  const signBase = keys.map((key) => `${key}=${params[key]}`).join('&');",
      "  params.sign = createHash('md5').update(signBase + SECRET).digest('hex');",
      '  return params;',
      '}',
    ];
    const verdict = classify(lines, 3, 'src/api.ts');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('signature');
  });

  it('keeps an OAuth body hash', () => {
    const lines = [
      'function oauthParams(reqConfig, additionalParams) {',
      "  const hash = crypto.createHash('sha1').update(bodyString).digest('base64');",
      "  additionalParams['oauth_body_hash'] = hash;",
      '}',
    ];
    const verdict = classify(lines, 1, 'src/oauth.ts');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('signature');
  });

  it('keeps an integrity comparison against a trusted value', () => {
    const lines = [
      'def verify_blob(scan_bytes, trusted):',
      '    blob = hashlib.sha1(f"blob {len(scan_bytes)}\\0".encode() + scan_bytes).hexdigest()',
      '    if blob not in trusted:',
      '        raise SetupError("not approved")',
    ];
    const verdict = classify(lines, 1, 'src/ci_onboarding.py');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('integrity_check');
  });

  it('keeps a weak cipher protecting confidentiality or authentication', () => {
    const lines = [
      'export function vncAuthResponse(password: string, challenge: Uint8Array): Buffer {',
      '  const key = Buffer.alloc(8);',
      '  Buffer.from(password, "latin1").copy(key, 0, 0, 8);',
      '  const des = createCipheriv("des-ecb", key.map(reverseBits), null).setAutoPadding(false);',
      '  return Buffer.concat([des.update(challenge), des.final()]);',
      '}',
    ];
    const verdict = classify(lines, 3, 'src/vnc.ts');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('weak_cipher');
  });

  it('keeps a weak digest exposed in a TLS/DTLS algorithm switch', () => {
    const lines = [
      'func (a Algorithm) Digest(b []byte) []byte {',
      '    switch a {',
      '    case MD5:',
      '        hash := md5.Sum(b)',
      '        return hash[:]',
      '    case SHA1:',
      '        hash := sha1.Sum(b)',
      '        return hash[:]',
      '    }',
      '}',
    ];
    const verdict = classify(lines, 6, 'pkg/crypto/hash/hash.go');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('protocol_security');
  });

  it('keeps a cache key whose hit controls a security verdict', () => {
    const lines = [
      'export async function scanInstructionsCached({ text }, opts = {}) {',
      '  const t = thresholds(opts.env ?? process.env);',
      '  const key = createHash("sha1").update(text).digest("hex");',
      '  const hit = readCache()[key];',
      '  if (hit) return { flagged: judgeInstructions(hit.kind, hit.p, t), cached: true };',
      '}',
    ];
    const verdict = classify(lines, 2, 'src/skills.js');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('security_cache_key');
  });

  it('keeps a security-decision cache key named cacheKey, ahead of the loose cache-filename pattern', () => {
    const lines = [
      'export async function scanInstructionsCached({ text }, opts = {}) {',
      '  const cacheKey = createHash("sha1").update(text).digest("hex");',
      '  const hit = readCache()[cacheKey];',
      '  if (hit) return { flagged: judgeInstructions(hit.kind, hit.p, t), cached: true };',
      '}',
    ];
    const verdict = classify(lines, 1, 'src/skills.js');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('security_cache_key');
  });

  it('keeps a password hash when the same block also computes a keyed HMAC', () => {
    const lines = [
      'def store_password(password, salt, pepper):',
      '    digest = hashlib.md5(password + salt).hexdigest()',
      '    mac = hmac.new(pepper, digest.encode(), hashlib.sha1).hexdigest()',
      '    return digest, mac',
    ];
    const verdict = classify(lines, 1, 'src/users.py');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('password_kdf');
  });

  it('keeps a trusted comparison over a buffer subarray as an integrity check, not a format header', () => {
    const lines = [
      'export function verify(buf: Buffer, trusted: string): boolean {',
      "  const digest = createHash('md5').update(buf.subarray(4)).digest('hex');",
      '  return digest === trusted;',
      '}',
    ];
    const verdict = classify(lines, 1, 'src/verify.ts');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('integrity_check');
  });

  it('keeps a password hash near a database lookup', () => {
    const lines = [
      'def lookup_user_password(db, username, password):',
      '    row = db.users.find({ "username": username })',
      '    return hashlib.md5(password.encode()).hexdigest()',
    ];
    const verdict = classify(lines, 2, 'src/auth.py');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('password_kdf');
  });

  it('keeps PII pseudonymisation with a deterministic weak hash', () => {
    const lines = [
      'async deleteAccount(userId: string) {',
      '  const hash = (value: string) =>',
      "    createHash('md5').update(value).digest('hex');",
      '  return this.user.update({ data: { email: `deleted_${hash(user.email)}`, name: user.name ? hash(user.name) : null } });',
      '}',
    ];
    const verdict = classify(lines, 2, 'src/users.ts');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('pii_pseudonym');
  });
});

describe('classifyCryptoRole — undecided contexts stay reported', () => {
  it('returns unknown for a generic digest helper with no role signal', () => {
    const lines = [
      'protected static String md5(String sourceStr) {',
      '    MessageDigest md = MessageDigest.getInstance("MD5");',
      '    md.update(sourceStr.getBytes("utf-8"));',
      '    return hex(md.digest());',
      '}',
    ];
    const verdict = classify(lines, 1, 'src/AuthFilter.java');
    expect(verdict.role).toBe('unknown');
  });

  it('does not let a neighbouring function’s HMAC leak into the current function', () => {
    const lines = [
      'def wordpress_passwd(password, salt):',
      '    prehashed = base64.b64encode(hmac.new(b"wp-sha384", password, sha384).digest())',
      '    return bcrypt_passwd(prehashed, salt)',
      '',
      'def joomla_passwd(password, salt):',
      '    return "%s:%s" % (md5(getBytes(password) + getBytes(salt)).hexdigest(), salt)',
    ];
    const verdict = classify(lines, 5, 'lib/hash.py');
    expect(verdict.role).toBe('security');
    expect(verdict.category).toBe('password_kdf');
  });
});

describe('enclosingBlock', () => {
  it('finds the enclosing function by indentation', () => {
    const lines = [
      'def first():',
      '    return 1',
      '',
      'def second():',
      '    x = 1',
      '    return x',
    ];
    expect(enclosingBlock(lines, 5)).toEqual([3, 5]);
  });
});

describe('isWeakCryptoFinding', () => {
  it('matches weak-crypto rules and CWE-327/CWE-328 findings', () => {
    expect(isWeakCryptoFinding({ ruleId: 'arniko.weak-crypto.hash.javascript' })).toBe(true);
    expect(isWeakCryptoFinding({ rule: 'arniko.weak-crypto.php' })).toBe(true);
    expect(isWeakCryptoFinding({ cwe: 'CWE-327' })).toBe(true);
    expect(isWeakCryptoFinding({ cwe: 'CWE-328' })).toBe(true);
    expect(isWeakCryptoFinding({ ruleId: 'arniko.sql-injection.python', cwe: 'CWE-89' })).toBe(false);
  });
});

describe('excludeNonSecurityCryptoFindings', () => {
  const sources: Record<string, string> = {
    'src/ws.ts': [
      "const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';",
      'export function websocketAccept(key: string): string {',
      "  return createHash('sha1').update(key + GUID).digest('base64');",
      '}',
    ].join('\n'),
    'src/sign.ts': [
      'export function sign(params: Record<string, string>, secret: string): string {',
      "  return createHash('md5').update(JSON.stringify(params) + secret).digest('hex');",
      '}',
    ].join('\n'),
  };
  const readSource = (file: string): string | null => sources[file] ?? null;

  it('excludes a non-security weak-crypto finding with the crypto-role ref', () => {
    const findings: CryptoRoleCandidate[] = [
      { file: 'src/ws.ts', line: 3, ruleId: 'arniko.weak-crypto.hash.javascript', cwe: 'CWE-327' },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: CRYPTO_ROLE_EXCLUSION });
  });

  it('keeps a security-relevant weak-crypto finding', () => {
    const findings: CryptoRoleCandidate[] = [
      { file: 'src/sign.ts', line: 2, ruleId: 'arniko.weak-crypto.hash.javascript', cwe: 'CWE-327' },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toBeUndefined();
  });

  it('keeps a finding whose source cannot be read, or whose line is missing', () => {
    const findings: CryptoRoleCandidate[] = [
      { file: 'src/missing.ts', line: 1, ruleId: 'arniko.weak-crypto.hash.javascript' },
      { file: 'src/ws.ts', ruleId: 'arniko.weak-crypto.hash.javascript' },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toBeUndefined();
    expect(out[1]?.exclusion).toBeUndefined();
  });

  it('leaves a finding another rule already excluded with its own exclusion', () => {
    const findings: CryptoRoleCandidate[] = [
      {
        file: 'src/ws.ts',
        line: 3,
        ruleId: 'arniko.weak-crypto.hash.javascript',
        exclusion: { kind: 'exclusion_rule', ref: 'test-path' },
      },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: 'test-path' });
  });

  it('does not touch findings from other rule classes', () => {
    const findings: CryptoRoleCandidate[] = [
      { file: 'src/ws.ts', line: 3, ruleId: 'arniko.sql-injection.python', cwe: 'CWE-89' },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toBeUndefined();
  });

  it('drops a proof when it excludes a finding, so the exclusion applies', () => {
    const findings: CryptoRoleCandidate[] = [
      {
        file: 'src/ws.ts',
        line: 3,
        ruleId: 'arniko.weak-crypto.hash.javascript',
        cwe: 'CWE-327',
        proof: { kind: 'executable_proof', ref: 'proof-1' },
      },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: CRYPTO_ROLE_EXCLUSION });
    expect(out[0]?.proof).toBeUndefined();
  });

  it('keeps a proof on a finding it does not exclude', () => {
    const findings: CryptoRoleCandidate[] = [
      {
        file: 'src/sign.ts',
        line: 2,
        ruleId: 'arniko.weak-crypto.hash.javascript',
        cwe: 'CWE-327',
        proof: { kind: 'executable_proof', ref: 'proof-2' },
      },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, readSource);
    expect(out[0]?.exclusion).toBeUndefined();
    expect(out[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'proof-2' });
  });
});

describe('targetSourceReader', () => {
  it('reads a finding path under a directory target', () => {
    const root = mkdtempSync(join(tmpdir(), 'crypto-role-'));
    try {
      mkdirSync(join(root, 'src'));
      writeFileSync(join(root, 'src', 'a.ts'), 'export const x = 1;\n');
      const read = targetSourceReader(root, 'path');
      expect(read('src/a.ts')).toBe('export const x = 1;\n');
      expect(read('src/missing.ts')).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reads the target file and skips a finding that names a different file', () => {
    const root = mkdtempSync(join(tmpdir(), 'crypto-role-'));
    try {
      const file = join(root, 'one.ts');
      writeFileSync(file, 'export const y = 2;\n');
      const read = targetSourceReader(file, 'path');
      expect(read('one.ts')).toBe('export const y = 2;\n');
      expect(read(file)).toBe('export const y = 2;\n');
      expect(read('other.ts')).toBeNull();
      expect(read('/etc/passwd')).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('refuses finding paths that escape the target root', () => {
    const root = mkdtempSync(join(tmpdir(), 'crypto-role-'));
    const outside = mkdtempSync(join(tmpdir(), 'crypto-role-outside-'));
    try {
      writeFileSync(join(root, 'inside.ts'), 'export const a = 1;\n');
      writeFileSync(join(outside, 'outside.ts'), 'export const b = 2;\n');
      const read = targetSourceReader(root, 'path');
      expect(read('inside.ts')).toBe('export const a = 1;\n');
      expect(read(relative(root, join(outside, 'outside.ts')))).toBeNull();
      expect(read(join(outside, 'outside.ts'))).toBeNull();
      symlinkSync(join(outside, 'outside.ts'), join(root, 'link.ts'));
      expect(read('link.ts')).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it('reads nothing for an image target or a missing target', () => {
    expect(targetSourceReader('arniko:latest', 'image')('src/a.ts')).toBeNull();
    expect(targetSourceReader('/nonexistent/arniko-target', 'path')('src/a.ts')).toBeNull();
  });
});

describe('P30 — CRAM-MD5 hand-rolled HMAC-MD5 (kanboard/kanboard)', () => {
  // SANC-383 pilot40 site P30: SwiftMailer CramMd5Authenticator.php:66,
  // `$secret = pack('H32', md5($secret));`. The v2 rubric's keyed-MAC clause
  // makes this a false positive (role non_security, category hmac_keyed_mac),
  // and the deterministic filter must agree with that rubric flag.
  const LINES = [
    '            return false;',
    '        }',
    '    }',
    '',
    '    /**',
    '     * Generate a CRAM-MD5 response from a server challenge.',
    '     *',
    '     * @param string $secret',
    '     * @param string $challenge',
    '     *',
    '     * @return string',
    '     */',
    '    private function _getResponse($secret, $challenge)',
    '    {',
    '        if (strlen($secret) > 64) {',
    "            $secret = pack('H32', md5($secret));",
    '        }',
    '',
    '        if (strlen($secret) < 64) {',
    '            $secret = str_pad($secret, 64, chr(0));',
    '        }',
    '',
    '        $k_ipad = substr($secret, 0, 64) ^ str_repeat(chr(0x36), 64);',
    '        $k_opad = substr($secret, 0, 64) ^ str_repeat(chr(0x5C), 64);',
    '',
    "        $inner = pack('H32', md5($k_ipad.$challenge));",
    '        $digest = md5($k_opad.$inner);',
    '',
    '        return $digest;',
    '    }',
  ];
  const FILE = 'libs/swiftmailer/classes/Swift/Transport/Esmtp/Auth/CramMd5Authenticator.php';

  it('classifies the packed MD5 secret as a keyed HMAC (non-security)', () => {
    const verdict = classify(LINES, 15, FILE);
    expect(verdict.role).toBe('non_security');
    expect(verdict.category).toBe('hmac_keyed_mac');
  });

  it('excludes the finding through the crypto-role filter', () => {
    const findings: CryptoRoleCandidate[] = [
      { file: FILE, line: 16, ruleId: 'arniko.weak-crypto.php', cwe: 'CWE-327' },
    ];
    const out = excludeNonSecurityCryptoFindings(findings, () => LINES.join('\n'));
    expect(out[0]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: CRYPTO_ROLE_EXCLUSION });
  });
});
