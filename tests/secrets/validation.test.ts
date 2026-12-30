/**
 * The provider probes, answered offline.
 *
 * A probe's verdict is the part of this feature that can be wrong without
 * anyone noticing: a 200 that means "no" would report every dead key as live,
 * and a request that carried the credential in a URL would put it in a proxy
 * log. Both are checked here with a transport that the test writes, so no live
 * credential is spent and no provider is called.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadSecretPack } from '../../src/secrets/pack.js';
import { PROBE_ENDPOINTS, hasProbe, probeProviders, scrub, validateSecret } from '../../src/secrets/validate.js';
import { SecretsScanner } from '../../src/secrets/index.js';

const pack = loadSecretPack();
const REPO = fileURLToPath(new URL('../..', import.meta.url));
/** The pack's own example for a format no build can ask about. */
const MAILCHIMP = readFileSync(
  join(REPO, 'benchmark/rules/fixtures/arniko-secrets/mailchimp-key/vulnerable/config.env'),
  'utf8'
).trim();
const SECRET = 'kQ7mZ1pX5tR9wY2nC6vJ4hL8sT2bD0fE5gU7iO1l';

interface Call {
  url: string;
  init: RequestInit;
}

/** A transport that answers with one fixed response and records what it was asked. */
function responder(status: number, body: string): { calls: Call[]; fetch: typeof globalThis.fetch } {
  const calls: Call[] = [];
  const impl = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: String(input), init: init ?? {} });
    return new Response(body, { status });
  };
  return { calls, fetch: impl as unknown as typeof globalThis.fetch };
}

async function probe(key: string, status: number, body: string) {
  const { fetch } = responder(status, body);
  return validateSecret(key, { secret: SECRET, components: { 'arniko.secret.aws-secret-access-key': SECRET } }, {
    budget: { remaining: 1 },
    fetch,
  });
}

const CASES: Array<{ key: string; status: number; body: string; want: string; why: string }> = [
  { key: 'cloudflare', status: 200, body: '{"success":true,"result":{"status":"active"}}', want: 'valid', why: 'the token report says active' },
  { key: 'cloudflare', status: 200, body: '{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}', want: 'invalid', why: 'Cloudflare answers 200 for a dead token' },
  { key: 'datadog', status: 200, body: '{"valid":true}', want: 'valid', why: 'the validate route says valid' },
  { key: 'datadog', status: 200, body: '{"valid":false}', want: 'invalid', why: 'the validate route says not valid' },
  { key: 'linear', status: 200, body: '{"data":{"viewer":{"id":"u1","name":"me"}}}', want: 'valid', why: 'GraphQL answered with a viewer' },
  { key: 'linear', status: 200, body: '{"errors":[{"message":"Authentication required"}]}', want: 'invalid', why: 'GraphQL answers 200 with an error' },
  { key: 'slack', status: 200, body: '{"ok":true,"team":"t","user":"u"}', want: 'valid', why: 'auth.test said ok' },
  { key: 'slack', status: 200, body: '{"ok":false,"error":"invalid_auth"}', want: 'invalid', why: 'Slack answers 200 for a bad token' },
  { key: 'slack', status: 200, body: '{"ok":false,"error":"ratelimited"}', want: 'unknown', why: 'a limit is not a verdict about the key' },
  { key: 'notion', status: 200, body: '{"object":"user","id":"u1"}', want: 'valid', why: 'the bot user came back' },
  { key: 'figma', status: 200, body: '{"id":"1","handle":"me"}', want: 'valid', why: 'the user came back' },
  { key: 'huggingface', status: 200, body: '{"name":"me"}', want: 'valid', why: 'the account name came back' },
  { key: 'heroku', status: 200, body: '{"email":"a@b.c"}', want: 'valid', why: 'the account came back' },
  { key: 'buildkite', status: 200, body: '{"id":"u1","name":"me"}', want: 'valid', why: 'the user came back' },
  { key: 'circleci', status: 200, body: '{"login":"me"}', want: 'valid', why: 'the user came back' },
  { key: 'replicate', status: 200, body: '{"username":"me"}', want: 'valid', why: 'the account came back' },
  { key: 'snyk', status: 200, body: '{"username":"me"}', want: 'valid', why: 'the user came back' },
  { key: 'square', status: 200, body: '{"locations":[{"id":"L1"}]}', want: 'valid', why: 'the locations came back' },
  { key: 'cohere', status: 200, body: '{"models":[{"name":"m"}]}', want: 'valid', why: 'the model list came back' },
  { key: 'groq', status: 200, body: '{"data":[{"id":"m"}]}', want: 'valid', why: 'the model list came back' },
  { key: 'openrouter', status: 200, body: '{"data":{"label":"key"}}', want: 'valid', why: 'the key record came back' },
  { key: 'postmark', status: 200, body: '{"ID":1,"Name":"srv"}', want: 'valid', why: 'the server came back' },
  { key: 'terraform', status: 200, body: '{"data":{"attributes":{"username":"me"}}}', want: 'valid', why: 'the account came back' },
  { key: 'aws', status: 200, body: '<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::1:user/x</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>', want: 'valid', why: 'the signed call returned an identity' },
  { key: 'aws', status: 403, body: '<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>', want: 'invalid', why: 'AWS named the reason' },
  { key: 'aws', status: 403, body: '<ErrorResponse><Error><Code>ExpiredToken</Code></Error></ErrorResponse>', want: 'revoked', why: 'AWS said the credential expired' },
  { key: 'github', status: 401, body: '{"message":"Bad credentials"}', want: 'invalid', why: 'the provider refused it' },
  { key: 'github', status: 429, body: '{}', want: 'unknown', why: 'a rate limit is not a verdict' },
  { key: 'github', status: 503, body: 'oops', want: 'unknown', why: 'a provider fault is not a verdict' },
  { key: 'github', status: 302, body: '', want: 'unknown', why: 'a redirect is not followed' },
];

describe('what each probe makes of an answer', () => {
  for (const testCase of CASES) {
    it(`${testCase.key}: ${testCase.status} is ${testCase.want} because ${testCase.why}`, async () => {
      const outcome = await probe(testCase.key, testCase.status, testCase.body);
      expect(outcome.status, JSON.stringify(outcome)).toBe(testCase.want);
      expect(outcome.reason).not.toContain(SECRET);
    });
  }

  it('never answers valid on a status alone', async () => {
    // Every probe that can be answered 200 with "no" is named here. If a new
    // probe treats 200 as proof, this list is where it should be added.
    const denials: Array<[string, string]> = [
      ['cloudflare', '{"success":false,"errors":[{"code":1000,"message":"nope"}]}'],
      ['datadog', '{"valid":false}'],
      ['linear', '{"errors":[{"message":"nope"}]}'],
      ['slack', '{"ok":false,"error":"invalid_auth"}'],
    ];
    for (const [key, body] of denials) {
      const outcome = await probe(key, 200, body);
      expect(outcome.status, key).not.toBe('valid');
    }
  });
});

describe('the credential never travels in a URL', () => {
  it('puts every probe credential in a header and never in the URL or the body', async () => {
    const failures: string[] = [];
    for (const key of probeProviders()) {
      const { calls, fetch } = responder(200, '{}');
      await validateSecret(
        key,
        { secret: SECRET, components: { 'arniko.secret.aws-secret-access-key': SECRET } },
        { budget: { remaining: 1 }, fetch }
      );
      if (calls.length === 0) {
        failures.push(`${key}: made no request, so this test checked nothing`);
        continue;
      }
      for (const call of calls) {
        if (call.url.includes(SECRET)) failures.push(`${key}: the credential is in the URL`);
        if (String(call.init.body ?? '').includes(SECRET)) failures.push(`${key}: the credential is in the body`);
        const headers = JSON.stringify(call.init.headers ?? {});
        const encoded = Buffer.from(`api:${SECRET}`).toString('base64');
        if (!headers.includes(SECRET) && !headers.includes(encoded)) {
          failures.push(`${key}: the credential is in no header, so where it went is unknown`);
        }
      }
    }
    expect(failures).toEqual([]);
  });

  it('names exactly one fixed endpoint for every provider probe', () => {
    expect(Object.keys(PROBE_ENDPOINTS).sort()).toEqual(probeProviders());
    for (const key of probeProviders()) {
      expect(PROBE_ENDPOINTS[key], key).toMatch(/^https:\/\//);
    }
  });

  it('asks only the endpoint the pack table names', async () => {
    const failures: string[] = [];
    for (const key of probeProviders()) {
      const { calls, fetch } = responder(200, '{}');
      await validateSecret(
        key,
        { secret: SECRET, components: { 'arniko.secret.aws-secret-access-key': SECRET } },
        { budget: { remaining: 1 }, fetch }
      );
      if (calls[0]?.url !== PROBE_ENDPOINTS[key]) failures.push(`${key}: asked ${calls[0]?.url}`);
    }
    expect(failures).toEqual([]);
  });
});

describe('a scan that asks about its findings', () => {
  it('marks a format it cannot ask as needs_validation, with the pack reason', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-validate-'));
    // A Mailchimp key names its own data centre, so the pack declares no probe.
    writeFileSync(join(root, 'app.env'), `${MAILCHIMP}\n`);
    const result = await new SecretsScanner({ validation: true }).run({ type: 'codebase', identifier: root });

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    const finding = result.findings[0]!;
    expect(finding.metadata?.['validationStatus']).toBe('needs_validation');
    expect(String(finding.metadata?.['validationReason'])).toMatch(/data centre/);
    expect(result.metadata?.['needsValidation']).toBe(1);
    expect(result.metadata?.['validated']).toBe(0);
    // Nothing was asked, so nothing was spent.
    expect(pack.rules.find((rule) => rule.id === finding.ruleId)?.validate).toBeUndefined();
  });

  it('reads one file when the scan is pointed at a file', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-one-file-'));
    const file = join(root, 'app.env');
    writeFileSync(file, `${MAILCHIMP}\n`);
    const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: file });
    expect(result.status).toBe('completed');
    expect(result.metadata?.['filesScanned']).toBe(1);
    expect(result.findings).toHaveLength(1);
  });

  it('fails a scan whose target does not exist instead of reporting nothing over it', async () => {
    // The false-clean class this pack keeps paying for: a target that was never
    // read must not come back as a completed run with no findings.
    const result = await new SecretsScanner({}).run({
      type: 'codebase',
      identifier: join(tmpdir(), 'arniko-secrets-no-such-path-4f2a9c'),
    });
    expect(result.status).toBe('failed');
    expect(result.error).toMatch(/could not be read/);
    expect(result.findings).toEqual([]);
  });

  it('says nothing about validation when the scan did not ask', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-quiet-'));
    writeFileSync(join(root, 'app.env'), `${MAILCHIMP}\n`);
    const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    expect(result.findings[0]?.metadata?.['validationStatus']).toBeUndefined();
    expect(result.metadata?.['needsValidation']).toBe(0);
  });

  it('names the gap when the pack asks for a probe this build does not have', async () => {
    // A rule that declares a probe the build cannot run is a stated error, not
    // a silent skip that reads like an unasked format. The pack here is one
    // written for this test: it names a `mailchimp` probe, which no build has.
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-missing-probe-'));
    const value = `mtk-${'kq7mz1px'.repeat(3)}`;
    writeFileSync(join(root, 'app.env'), `PROBE_KEY=${value}\n`);
    const packPath = join(root, 'pack.yml');
    writeFileSync(
      packPath,
      `# pack: arniko-secrets
# version: 9.9.9
rules:
  - id: arniko.secret.missing-probe
    provider: mailchimp
    description: 'A key whose probe this build does not have is committed.'
    severity: high
    confidence: high
    keywords: ['mtk-']
    regex: '(mtk-[A-Za-z0-9]{24})'
    validate: mailchimp
`
    );

    const result = await new SecretsScanner({ packPath, validation: true }).run({
      type: 'codebase',
      identifier: root,
    });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    const finding = result.findings[0]!;
    expect(finding.metadata?.['validationStatus']).toBe('error');
    expect(String(finding.metadata?.['validationReason'])).toMatch(/this build has none/);
  });

  it('does not treat an object prototype member as a probe', () => {
    // `'toString' in PROBES` is true. A rule could name it, pass the loader, and
    // produce a finding with no verdict at all.
    for (const name of ['toString', 'constructor', '__proto__', 'valueOf']) {
      expect(hasProbe(name), name).toBe(false);
    }
    for (const rule of pack.rules) {
      if (rule.validate !== undefined) expect(hasProbe(rule.validate), rule.id).toBe(true);
    }
  });

  it('reports an unknown probe name as an error rather than a verdict', async () => {
    const outcome = await validateSecret('toString', { secret: SECRET }, { budget: { remaining: 1 } });
    expect(outcome.status).toBe('error');
    expect(outcome.reason).toMatch(/no probe is registered/);
  });
});

describe('provider response safety', () => {
  it('scrubs composite credentials and their encoded forms', () => {
    const second = 'aws/secret+access=key%value-123456';
    const text = `raw ${second} url ${encodeURIComponent(second)} basic ${Buffer.from(`api:${second}`).toString('base64')} url64 ${Buffer.from(second).toString('base64url')}`;
    const cleaned = scrub(text, 'access-key-id', second);
    expect(cleaned).not.toContain(second);
    expect(cleaned).not.toContain(encodeURIComponent(second));
    expect(cleaned).not.toContain(Buffer.from(`api:${second}`).toString('base64'));
    expect(cleaned).not.toContain(Buffer.from(second).toString('base64url'));
    expect(encodeURIComponent(second)).not.toBe(second);
  });

  it('hands the components to the scrubber when a probe throws', async () => {
    const secretKey = 'aws-secret-access-key-value-123456';
    const outcome = await validateSecret(
      'aws',
      { secret: 'access-key-id', components: { 'arniko.secret.aws-secret-access-key': secretKey } },
      {
        budget: { remaining: 1 },
        fetch: (async () => {
          throw new Error(`proxy error with ${secretKey}`);
        }) as unknown as typeof globalThis.fetch,
      }
    );
    expect(outcome.status).toBe('error');
    expect(outcome.reason).not.toContain(secretKey);
    expect(outcome.reason).toContain('[REDACTED]');
  });

  it('bounds the response body it reads', async () => {
    let pulled = 0;
    const chunk = new Uint8Array(4 * 1024).fill(65);
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += chunk.byteLength;
        controller.enqueue(chunk);
      },
    });
    const outcome = await validateSecret(
      'github',
      { secret: SECRET },
      {
        budget: { remaining: 1 },
        fetch: (async () => new Response(body, { status: 500 })) as unknown as typeof globalThis.fetch,
      }
    );
    expect(outcome.status).toBe('unknown');
    // The cap is 64 KiB; prefetch can overshoot by a few chunks but never runs
    // unbounded.
    expect(pulled).toBeLessThanOrEqual(32 * chunk.byteLength);
  });

  it('scrubs components from the AWS transport-failure path', async () => {
    const secretKey = 'aws-secret-access-key-value-123456';
    const outcome = await validateSecret(
      'aws',
      { secret: 'access-key-id', components: { 'arniko.secret.aws-secret-access-key': secretKey } },
      {
        budget: { remaining: 1 },
        fetch: (async () => new Response(`error echoing ${secretKey}`, { status: 503 })) as unknown as typeof globalThis.fetch,
      }
    );
    expect(outcome.status).toBe('unknown');
    expect(outcome.reason).not.toContain(secretKey);
  });

  it('reads a 5xx AWS body as a transport failure, not a revoked key', async () => {
    const outcome = await probe(
      'aws',
      503,
      '<ErrorResponse><Error><Code>ExpiredToken</Code></Error></ErrorResponse>'
    );
    expect(outcome.status).toBe('unknown');
  });
});
