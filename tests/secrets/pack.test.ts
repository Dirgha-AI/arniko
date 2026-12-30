/**
 * The credential pack: what it detects, what it refuses to report, and what it
 * promises before it sends anything off the machine.
 *
 * Each test names the defect it would catch. The three that matter most are the
 * false-clean one (a pack that cannot load must fail the scan, not return no
 * findings), the false-positive one (a publishable key must not be reported),
 * and the leak one (a validation request must not put the credential anywhere a
 * log could keep it).
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compilePack, loadSecretPack, packIdentity, SECRET_PACK_ID } from '../../src/secrets/pack.js';
import { denied, detectText, detectTree, entropy, redact } from '../../src/secrets/detect.js';
import { createHmac } from 'node:crypto';
import { PROBE_ENDPOINTS, awsSigningKey, hasProbe, probeProviders, scrub, validateSecret } from '../../src/secrets/validate.js';
import { SecretsScanner, toFinding } from '../../src/secrets/index.js';

const pack = loadSecretPack();

describe('the pack describes itself', () => {
  it('declares the id and version a scan cites', () => {
    const identity = packIdentity();
    expect(identity.id).toBe(SECRET_PACK_ID);
    expect(identity.version).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('refuses a pack file with no version header rather than scanning with it', () => {
    const text = readWithoutVersion();
    expect(() => compilePack(text)).toThrow(/no '# version:' header/);
  });

  it('refuses a rule that pairs with a rule the pack does not declare', () => {
    const text = comments('arniko-secrets', '1.0.0') + `
rules:
  - id: arniko.secret.one
    provider: one
    description: d
    severity: high
    confidence: high
    keywords: ['one']
    regex: '(one[0-9]+)'
    needsValidation: 'a pack written for one assertion'
    components:
      - id: arniko.secret.absent
        within: 3
`;
    expect(() => compilePack(text)).toThrow(/does not declare/);
  });

  it('refuses a rule that declares more components than the detector pairs', () => {
    const text = comments('arniko-secrets', '1.0.0') + `
rules:
  - id: arniko.secret.one
    provider: one
    description: d
    severity: high
    confidence: high
    keywords: ['one']
    regex: '(one[0-9]+)'
    needsValidation: 'a pack written for one assertion'
    components:
      - id: arniko.secret.two
        within: 3
      - id: arniko.secret.three
        within: 3
  - id: arniko.secret.two
    provider: two
    description: d
    severity: high
    confidence: high
    keywords: ['two']
    regex: '(two[0-9]+)'
    needsValidation: 'a pack written for one assertion'
  - id: arniko.secret.three
    provider: three
    description: d
    severity: high
    confidence: high
    keywords: ['three']
    regex: '(three[0-9]+)'
    needsValidation: 'a pack written for one assertion'
`;
    expect(() => compilePack(text)).toThrow(/pairs one/);
  });

  it('refuses a denylist entry with no reason, because a suppression nobody can explain cannot be reviewed', () => {
    const text = comments('arniko-secrets', '1.0.0') + `
rules:
  - id: arniko.secret.one
    provider: one
    description: d
    severity: high
    confidence: high
    keywords: ['one']
    regex: '(one[0-9]+)'
    needsValidation: 'a pack written for one assertion'
denylist:
  - id: unexplained
    regex: '^one1$'
`;
    expect(() => compilePack(text)).toThrow(/no 'reason'/);
  });
});

describe('detection', () => {
  it('reports a cloud key pair once, as a pair, not as two findings', () => {
    const text = 'AWS_ACCESS_KEY_ID=AKIA' + 'Z3M4QW7YHN2K5P6R\nAWS_SECRET_ACCESS_KEY=vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK\n';
    const found = detectText(text, 'aws.env', pack).filter((entry) => entry.suppressed === null);
    expect(found).toHaveLength(1);
    expect(found[0]?.match.rule.id).toBe('arniko.secret.aws-access-key-id');
    expect(found[0]?.component?.rule.id).toBe('arniko.secret.aws-secret-access-key');
  });

  it('still reports a secret key that stands alone, because it is a leak by itself', () => {
    const text = 'aws_secret_access_key = "vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK"\n';
    const found = detectText(text, 'aws.env', pack).filter((entry) => entry.suppressed === null);
    expect(found.map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.aws-secret-access-key']);
  });

  it('does not report the access key id when no secret sits beside it', () => {
    const text = 'AWS_ACCESS_KEY_ID=AKIA' + 'Z3M4QW7YHN2K5P6R\n';
    const found = detectText(text, 'aws.env', pack).filter((entry) => entry.suppressed === null);
    expect(found).toHaveLength(0);
  });

  it('rejects a value that is the right length and the wrong shape', () => {
    const flat = 'aws_secret_access_key = "' + 'a'.repeat(40) + '"\n';
    const found = detectText(flat, 'aws.env', pack).filter(
      (entry) => entry.match.rule.id === 'arniko.secret.aws-secret-access-key'
    );
    expect(found).toHaveLength(0);
  });

  it('redacts the credential in evidence and keeps only its ends', () => {
    // Two characters at each end, twelve asterisks between them, whatever the
    // value's length: enough to tell two keys apart, not enough to use one.
    expect(redact('AKIA' + 'Z3M4QW7YHN2K5P6R')).toBe('AK************6R');
    expect(redact('short')).toBe('[REDACTED]');
  });

  it('computes entropy in bits per character', () => {
    expect(entropy('aaaa')).toBe(0);
    expect(entropy('abcd')).toBeCloseTo(2, 5);
  });

  it('never reads a binary file as text', () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-'));
    writeFileSync(join(root, 'image.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
    writeFileSync(join(root, 'app.env'), 'GITHUB_TOKEN=ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU\n');
    const found = detectTree(root, pack);
    expect(found.filesScanned).toBe(1);
    expect(found.matches).toHaveLength(1);
  });
});

describe('the denylist', () => {
  it('discards a publishable key and can say why', () => {
    const reason = denied(pack, 'pk_test_51H8xQ2KgZ3mNpQrStUvWxYz1', 'STRIPE_KEY=pk_test_51H8xQ2KgZ3mNpQrStUvWxYz1');
    expect(reason?.id).toBe('stripe-publishable-key');
    expect(reason?.reason).toMatch(/publishable keys are meant to ship in client code/i);
  });

  it('keeps the suppression honest for a key that only looks public', () => {
    // The Stripe entry is narrowed by keyword: a value of the right shape in a
    // file that never names Stripe is not suppressed.
    expect(denied(pack, 'pk_test_51H8xQ2KgZ3mNpQrStUvWxYz1', 'SOME_KEY=pk_test_51H8xQ2KgZ3mNpQrStUvWxYz1')).toBeNull();
  });

  it('discards a Mapbox public token, which ships in client code', () => {
    const token = 'pk.eyJ1Ijoia1E3bVoxcFg1dFI5IiwiYSI6ImNsazdxN216MXB4NSJ9.kQ7mZ1pX5tR9wY2nC6vJ4hL8sT2';
    expect(denied(pack, token, `MAPBOX_TOKEN=${token}`)?.id).toBe('mapbox-public-token');
    // The secret token is the same shape one prefix over, and it is not public.
    expect(denied(pack, token.replace('pk.', 'sk.'), `MAPBOX_SECRET=${token.replace('pk.', 'sk.')}`)).toBeNull();
  });

  it('discards an environment-variable reference, which is not a literal', () => {
    expect(denied(pack, '${DB_PASSWORD}', 'DATABASE_URL=postgres://app:${DB_PASSWORD}@db/app')?.id).toBe(
      'environment-interpolation'
    );
  });

  it('gives every entry a provider and a reason', () => {
    for (const entry of pack.denylist) {
      expect(entry.provider, entry.id).not.toBe('');
      expect(entry.reason.length, entry.id).toBeGreaterThan(20);
    }
  });
});

describe('a match-scoped allowlist', () => {
  const scoped = compilePack(
    comments('arniko-secrets', '1.0.0') +
      `
rules:
  - id: arniko.secret.one
    provider: one
    description: d
    severity: high
    confidence: high
    keywords: ['https://']
    regex: '(https?://[^\\s]+)'
    secretGroup: 1
    needsValidation: 'a pack written for one assertion'
    allowlists:
      - id: example-only
        description: A URL whose match names example.com is a sample.
        regexTarget: match
        regexes:
          - 'example\\.com'
`
  );

  it('tests the text the rule matched, not the whole line', () => {
    const line = 'a=https://user:s3cr3tP4ss@example.com/app b=https://user:s3cr3tP4ss@db.internal/app\n';
    const found = detectText(line, 'src/config.ts', scoped);
    expect(found.filter((entry) => entry.suppressed !== null).map((entry) => entry.suppressed!.id)).toEqual(['example-only']);
    expect(found.filter((entry) => entry.suppressed === null).map((entry) => entry.match.secret)).toEqual([
      'https://user:s3cr3tP4ss@db.internal/app',
    ]);
  });
});

describe('the validation path', () => {
  it('only ever talks to a fixed https endpoint', () => {
    // The property is that nothing in a URL can come from a finding: no
    // placeholder to fill in, and no query assignment a rule could set. A fixed
    // path segment that happens to be named `tokens` carries no credential, so
    // this test names templating rather than vocabulary.
    for (const [provider, url] of Object.entries(PROBE_ENDPOINTS)) {
      expect(url.startsWith('https://'), provider).toBe(true);
      expect(url, provider).not.toMatch(/[{}<>$]/);
    }
  });

  it('has an endpoint for every provider a rule names', () => {
    const named = new Set(pack.rules.map((rule) => rule.validate).filter((key): key is string => key !== undefined));
    expect([...named].sort()).toEqual(probeProviders());
    for (const key of named) {
      expect(hasProbe(key), key).toBe(true);
      expect(PROBE_ENDPOINTS[key], key).toBeDefined();
    }
  });

  it('scrubs the credential out of anything a provider sends back', () => {
    const secret = 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU';
    const message = scrub(`bad credentials: ${secret} is not valid`, secret);
    expect(message).not.toContain(secret);
    expect(message).toContain('[REDACTED]');
  });

  it('reports a missing probe as an error rather than throwing', async () => {
    const outcome = await validateSecret('nope', { secret: 'x' }, { budget: { remaining: 1 } });
    expect(outcome.status).toBe('error');
    expect(outcome.reason).toMatch(/no probe is registered/);
  });

  it('spends no request when the budget is exhausted, and says so', async () => {
    const outcome = await validateSecret(
      'github',
      { secret: 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU' },
      { budget: { remaining: 0 } }
    );
    expect(outcome.status).toBe('unknown');
    expect(outcome.reason).toMatch(/budget/);
  });

  it('reports a transport failure as a stated error, not a verdict about the key', async () => {
    const outcome = await validateSecret(
      'github',
      { secret: 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU' },
      { budget: { remaining: 1 }, timeoutMs: 1 }
    );
    expect(['error', 'unknown']).toContain(outcome.status);
    expect(outcome.reason).not.toContain('ghp_K3f9');
  });

  it('says it cannot judge an AWS key id with no secret beside it', async () => {
    const outcome = await validateSecret('aws', { secret: 'AKIA' + 'Z3M4QW7YHN2K5P6R' }, { budget: { remaining: 1 } });
    expect(outcome.status).toBe('unknown');
    expect(outcome.reason).toMatch(/without its secret/);
  });
});

describe('the scanner', () => {
  it('fails the run when the pack cannot be read, instead of reporting a clean tree', async () => {
    const scanner = new SecretsScanner({ packPath: join(tmpdir(), 'no-such-pack.yml') });
    const result = await scanner.run({ type: 'codebase', identifier: tmpdir() });
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('internal');
    expect(result.error).toMatch(/could not be loaded/);
  });

  it('carries the pack id and version on a completed run', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-scan-'));
    writeFileSync(join(root, 'app.env'), 'GITHUB_TOKEN=ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU\n');
    const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    expect(result.status).toBe('completed');
    const packs = result.metadata?.['rulePacks'] as Array<{ id: string; version: string }>;
    expect(packs[0]?.id).toBe('arniko-secrets');
    expect(packs[0]?.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.ruleSource?.id).toBe('arniko-secrets');
  });

  it('marks a validated credential critical and records the provider answer', () => {
    const [entry] = detectText('GITHUB_TOKEN=ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU', 'x.env', pack);
    const finding = toFinding(entry!, { status: 'valid', reason: 'the provider accepted the credential', analysis: { login: 'octocat' } });
    expect(finding.severity).toBe('critical');
    expect(finding.metadata?.['validationStatus']).toBe('valid');
    expect(finding.evidence).not.toContain('ghp_K3f9');
  });
});

const DECODE_ROT13 = 'decode:\n  encodings: [base64, rot13]\n';
const DECODE_BASE64_HIGH = 'decode:\n  encodings: [base64]\n  confidence: high\n';
const DECODE_DEPTH_NINE = 'decode:\n  encodings: [base64]\n  maxDepth: 9\n';

/** One rule a compiled pack can hold, with whatever decode block the test needs. */
function packWith(decode: string, confidence = 'high'): string {
  return `${comments('arniko-secrets', '1.0.0')}${decode}
rules:
  - id: arniko.secret.one
    provider: one
    description: d
    severity: high
    confidence: ${confidence}
    keywords: ['one']
    regex: '(one[0-9]+)'
    needsValidation: 'a fixture rule nobody probes'
`;
}

function comments(id: string, version: string): string {
  return `# pack: ${id}\n# version: ${version}\n`;
}

function readWithoutVersion(): string {
  return `# pack: arniko-secrets\nrules:\n  - id: arniko.secret.one\n    provider: one\n    description: d\n    severity: high\n    confidence: high\n    keywords: ['one']\n    regex: '(one[0-9]+)'\n`;
}

describe('the decode policy is data the detector can honour', () => {
  it('tries only rules the policy admits inside a decoded payload', () => {
    const policy = pack.decode;
    expect(policy).toBeDefined();
    expect(policy?.encodings.length).toBeGreaterThan(0);
    expect(policy?.maxDepth).toBeGreaterThanOrEqual(1);
    expect(policy?.maxDepth).toBeLessThanOrEqual(3);
    // The gate that replaces the keyword prefilter: a payload holds the
    // credential and not the name of its provider, so only an expression that
    // stands alone may be tried inside one.
    const byId = new Map(pack.rules.map((rule) => [rule.id, rule]));
    expect(policy?.ruleIds.size).toBeGreaterThan(0);
    for (const id of policy?.ruleIds ?? []) expect(byId.get(id)?.confidence).toBe('high');
  });

  it('refuses a policy that names an encoding this build cannot unwrap', () => {
    expect(() => compilePack(packWith(DECODE_ROT13))).toThrow(/cannot unwrap/);
  });

  it('refuses a policy that names no encoding', () => {
    expect(() => compilePack(packWith('decode:\n  encodings: []\n'))).toThrow(/decode nothing/);
  });

  it('refuses a policy that would match nothing', () => {
    // A policy whose confidence gate admits no rule is a scan that unpacks every
    // blob and reports nothing from it, which reads as a tree with no encoded
    // credential.
    expect(() => compilePack(packWith(DECODE_BASE64_HIGH, 'medium'))).toThrow(/would match nothing/);
  });

  it('refuses a depth no detector would follow', () => {
    expect(() => compilePack(packWith(DECODE_DEPTH_NINE))).toThrow(/maxDepth/);
  });

  it('reads a pack with no decode policy as literal text only', () => {
    expect(compilePack(packWith('')).decode).toBeUndefined();
  });
});

describe('the prefilter and the pair bookkeeping', () => {
  it('reads a service-account document written as one long line', () => {
    // A minified JSON file puts the credential thousands of characters from the
    // keyword that announces it, which a line-scoped prefilter would drop.
    const padding = 'x'.repeat(3000);
    const json = `{"type": "service_account", "note": "${padding}", "private_key": "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7V-----END PRIVATE KEY-----"}`;
    const found = detectText(json, 'sa.json', pack).filter((entry) => entry.suppressed === null);
    // The block rule fires too, and both are true of this file; what is asserted
    // here is that the service-account rule is not lost to the distance.
    expect(found.map((entry) => entry.match.rule.id)).toContain('arniko.secret.gcp-service-account-key');
  });

  it('reports one secret once when two key ids sit beside it', () => {
    const text = [
      'AWS_ACCESS_KEY_ID=AKIA' + 'Z3M4QW7YHN2K5P6R',
      'BACKUP_KEY_ID=AKIA' + 'Q7W2N5P8R3T6V9X4',
      'AWS_SECRET_ACCESS_KEY=vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK',
    ].join('\n');
    const found = detectText(text, 'aws.env', pack).filter((entry) => entry.suppressed === null);
    const composites = found.filter((entry) => entry.component !== null);
    // One secret, two key ids beside it: the secret is the credential, so it is
    // reported once rather than once per key id.
    expect(composites).toHaveLength(1);
  });

  it('finds a private key block that spans lines', () => {
    const pem = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEA9f3a7c2e5b8d1a4f6c0e3b7d2a5f8c1e4b9d0a3f',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    const found = detectText(pem, 'signing.pem', pack).filter((entry) => entry.suppressed === null);
    expect(found.map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.private-key-block']);
  });
});

describe('the defects an adversarial review found', () => {
  it('derives the AWS signing key with the secret in the key, not the message', () => {
    const secret = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';
    const date = '20261124';
    // The documented order, written out: kDate = HMAC("AWS4"+secret, date),
    // then region, service and the terminator.
    const kDate = createHmac('sha256', `AWS4${secret}`).update(date).digest();
    const kRegion = createHmac('sha256', kDate).update('us-east-1').digest();
    const kService = createHmac('sha256', kRegion).update('sts').digest();
    const expected = createHmac('sha256', kService).update('aws4_request').digest();
    expect(awsSigningKey(secret, date).toString('hex')).toBe(expected.toString('hex'));
  });

  it('does not let a documented example key id swallow the real secret beside it', () => {
    const text = 'AWS_ACCESS_KEY_ID=AKIA' + 'IOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK\n';
    const found = detectText(text, 'aws.env', pack).filter((entry) => entry.suppressed === null);
    expect(found.map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.aws-secret-access-key']);
  });

  it('pairs two adjacent key pairs one to one, each with its own secret', () => {
    const text = [
      'AWS_ACCESS_KEY_ID=AKIA' + 'Z3M4QW7YHN2K5P6R',
      'AWS_SECRET_ACCESS_KEY=vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK',
      'AWS_ACCESS_KEY_ID=AKIA' + 'Q7W2N5P8R3T6V9X4',
      'AWS_SECRET_ACCESS_KEY=mN4pR7tW2xZ5bC8vK1qL6hJ9gF3dS0aE4iO7uY10',
    ].join('\n');
    const found = detectText(text, 'aws.env', pack).filter((entry) => entry.suppressed === null);
    const pairs = found.map((entry) => [entry.match.secret, entry.component?.secret]);
    expect(pairs).toEqual([
      ['AKIA' + 'Z3M4QW7YHN2K5P6R', 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK'],
      ['AKIA' + 'Q7W2N5P8R3T6V9X4', 'mN4pR7tW2xZ5bC8vK1qL6hJ9gF3dS0aE4iO7uY10'],
    ]);
  });

  it('reports an Anthropic key as an Anthropic key and not as an OpenAI key', () => {
    const text = 'ANTHROPIC_API_KEY=sk-ant-api03-aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0fI3lO6rU\n';
    const found = detectText(text, 'app.env', pack).filter((entry) => entry.suppressed === null);
    expect(found.map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.anthropic-key']);
  });

  it('captures an AWS secret whose last character is from the base64 alphabet', () => {
    for (const last of ['/', '+', '=']) {
      const value = `vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5Pq${last}`;
      const found = detectText(`aws_secret_access_key = "${value}"`, 'aws.env', pack).filter(
        (entry) => entry.suppressed === null
      );
      expect(found.map((entry) => entry.match.secret), last).toContain(value);
    }
  });

  it('reads a service-account document whatever order its keys are in', () => {
    const pem = '-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7V-----END PRIVATE KEY-----';
    const sorted = `{"private_key":"${pem}","type":"service_account"}`;
    const found = detectText(sorted, 'sa.json', pack).filter((entry) => entry.suppressed === null);
    const rule = found.find((entry) => entry.match.rule.id === 'arniko.secret.gcp-service-account-key');
    expect(rule?.match.secret).toBe(pem);
  });
});

describe('malformed packs fail with a pack error instead of a TypeError', () => {
  const header = comments('arniko-secrets', '1.0.0');
  const rule = (extra: string): string =>
    header +
    `
rules:
  - id: arniko.secret.one
    provider: one
    description: d
    severity: high
    confidence: high
    regex: '(one[0-9]+)'
    needsValidation: 'a pack written for one assertion'
${extra}`;

  it('refuses a null rule entry', () => {
    const text = header + `
rules:
  - null
  - id: arniko.secret.one
    regex: '(one[0-9]+)'
    needsValidation: 'x'
`;
    expect(() => compilePack(text)).toThrow(/rule entry must be a table/);
  });

  it('refuses non-array rule keywords and cwe', () => {
    expect(() => compilePack(rule("    keywords: 'not-a-list'\n"))).toThrow(/keywords.*array of strings/);
    expect(() => compilePack(rule("    cwe: 42\n"))).toThrow(/cwe.*array of strings/);
  });

  it('refuses a null denylist entry', () => {
    const text = rule('') + `denylist:\n  - null\n`;
    expect(() => compilePack(text)).toThrow(/denylist entry must be a table/);
  });

  it('refuses a decode policy whose encodings is not an array', () => {
    const text = rule('') + `decode:\n  encodings: base64\n`;
    expect(() => compilePack(text)).toThrow(/encodings must be an array/);
  });

  it('refuses a prototype member named as confidence', () => {
    const text = rule('') + `decode:\n  encodings: [base64]\n  confidence: toString\n`;
    expect(() => compilePack(text)).toThrow(/confidence must be high, medium or low/);
  });

  it('refuses a pack that is not a mapping', () => {
    expect(() => compilePack(header + '- one\n')).toThrow(/must hold a mapping/);
  });
});
