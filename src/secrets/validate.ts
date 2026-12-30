/**
 * Asking a provider whether a credential is live, without handing it a secret.
 *
 * ## What "without leaking it" means here, concretely
 *
 * A validation request is the one moment in a secret scan where a credential
 * leaves the machine. Five rules keep that from becoming a second incident:
 *
 * 1. **The endpoint is fixed per provider, not taken from the finding.** A rule
 *    cannot point the probe at a host of its choosing, so a malicious or careless
 *    rule pack cannot exfiltrate a key to an attacker's server.
 * 2. **The credential travels in a header or a signed request, never in a URL.**
 *    URLs reach proxy logs, server logs and error trackers; headers mostly do
 *    not. A provider that authenticates through the path (Telegram's
 *    `/bot<token>/`) is therefore not probed at all.
 * 3. **Redirects are not followed.** `redirect: 'manual'` and any 3xx becomes
 *    `unknown`. A redirect is how a fixed endpoint becomes an arbitrary one.
 * 4. **The response is not echoed.** A provider that repeats the credential back
 *    in an error body would otherwise put it in a report; every message is
 *    scrubbed of the credential before it is returned.
 * 5. **Nothing is logged, at any level.** The probe holds the credential in a
 *    local variable and returns a status plus a reason.
 *
 * A request budget bounds the whole run, because a scan of a large tree can find
 * hundreds of candidates and a provider will start answering 429.
 */

import { createHash, createHmac } from 'node:crypto';
import type { ValidationOutcome } from './types.js';

export interface ProbeInput {
  /** The credential the rule captured. */
  secret: string;
  /** Credentials the same composite match carried, keyed by rule id. */
  components?: Record<string, string>;
}

export interface ProbeContext {
  /** Total requests this run may make, across every provider. */
  budget: { remaining: number };
  timeoutMs?: number;
  /**
   * The transport. Injected by tests so a probe's verdict can be checked
   * against a response the test wrote, with no network and no live credential.
   */
  fetch?: typeof globalThis.fetch;
}

type Probe = (input: ProbeInput, context: ProbeContext) => Promise<ValidationOutcome>;

const DEFAULT_TIMEOUT_MS = 5_000;
/** Enough of an error body to explain a refusal, never enough to include a payload. */
const MAX_REASON_LENGTH = 200;

/**
 * The forms a credential can come back in.
 *
 * A provider that echoes a credential in an error body may echo it raw, as a
 * URL-encoded value or wrapped in the base64 Basic header it was sent in.
 * Scrubbing only the raw string leaves those variants in the report.
 */
function variantsOf(secret: string): string[] {
  if (secret.length === 0) return [];
  const variants = new Set<string>([secret, encodeURIComponent(secret)]);
  variants.add(Buffer.from(secret).toString('base64'));
  variants.add(Buffer.from(secret).toString('base64url'));
  variants.add(Buffer.from(`api:${secret}`).toString('base64'));
  return [...variants].filter((variant) => variant.length > 0);
}

/** Removes every credential (and its encoded forms) from any text a provider sends back. */
export function scrub(text: string, secret: string, ...extraSecrets: Array<string | undefined>): string {
  const variants = new Set<string>();
  for (const candidate of [secret, ...extraSecrets]) {
    if (typeof candidate !== 'string') continue;
    for (const variant of variantsOf(candidate)) variants.add(variant);
  }
  // Longest first so a shorter variant cannot split a longer one before it is matched.
  let cleaned = text;
  for (const variant of [...variants].sort((a, b) => b.length - a.length)) {
    cleaned = cleaned.split(variant).join('[REDACTED]');
  }
  return cleaned.replace(/\s+/g, ' ').trim().slice(0, MAX_REASON_LENGTH);
}

/** Every credential a composite match carried, for scrubbing provider responses. */
function componentSecrets(input: ProbeInput): string[] {
  return Object.values(input.components ?? {}).filter((value): value is string => typeof value === 'string' && value.length > 0);
}

interface ResponseShape {
  status: number;
  body: string;
}

/** Most of a provider response Arniko reads; enough for a verdict, never unbounded. */
const MAX_BODY_BYTES = 64 * 1024;

/** Reads at most `limit` bytes of a response body, cancelling the rest of the stream. */
async function readBoundedText(response: Response, limit = MAX_BODY_BYTES): Promise<string> {
  if (!response.body) {
    const text = await response.text().catch(() => '');
    return text.slice(0, limit);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = limit - total;
      const chunk = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString('utf8');
}

/**
 * One request, with the guard rails every probe shares.
 *
 * Returns `null` when the run's budget is exhausted, which each probe reports as
 * `unknown` with its own reason rather than as a verdict about the credential.
 */
async function request(
  url: string,
  init: RequestInit,
  context: ProbeContext
): Promise<ResponseShape | null> {
  if (context.budget.remaining <= 0) return null;
  context.budget.remaining -= 1;
  const send = context.fetch ?? globalThis.fetch;
  const response = await send(url, {
    ...init,
    redirect: 'manual',
    signal: AbortSignal.timeout(context.timeoutMs ?? DEFAULT_TIMEOUT_MS),
  });
  const body = await readBoundedText(response);
  return { status: response.status, body };
}

/** A 3xx means the endpoint moved, which is not ours to follow. */
function redirectOutcome(secret: string): ValidationOutcome {
  return {
    status: 'unknown',
    reason: scrub('the provider answered with a redirect, which Arniko does not follow', secret),
  };
}

/**
 * The shared reading of a status code.
 *
 * 401 and 403 mean different things at different providers, so each probe passes
 * its own verdict for them; everything else is decided here once. A 200 alone is
 * never treated as "valid" — the body has to say so, because several providers
 * answer 200 with `{"ok": false}`.
 */
function transportOutcome(status: number, secret: string, body: string, ...extraSecrets: string[]): ValidationOutcome | null {
  if (status === 429) {
    return { status: 'unknown', reason: scrub('the provider rate-limited the probe', secret, ...extraSecrets) };
  }
  if (status >= 500) {
    return { status: 'unknown', reason: scrub(`the provider answered ${status}`, secret, ...extraSecrets) };
  }
  if (status === 0 || body === '') {
    return { status: 'unknown', reason: 'the provider answered with no body' };
  }
  return null;
}

/** A bearer-header probe: the shape most providers accept. */
function bearerProbe(
  url: string,
  header: (secret: string) => Record<string, string>,
  verdict: (response: ResponseShape, secret: string) => ValidationOutcome
): Probe {
  return async (input, context) => {
    const response = await request(url, { method: 'GET', headers: header(input.secret) }, context);
    if (response === null) {
      return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    }
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    return verdict(response, input.secret);
  };
}

function expired(): ValidationOutcome {
  return { status: 'revoked', reason: 'the provider recognised the credential and refused it as expired or revoked' };
}

function refused(secret: string, body: string): ValidationOutcome {
  return { status: 'invalid', reason: scrub(`the provider refused the credential: ${body || 'no reason given'}`, secret) };
}

function accepted(analysis: Record<string, string>): ValidationOutcome {
  return { status: 'valid', reason: 'the provider accepted the credential', analysis };
}

/**
 * The AWS signing key for a date and region.
 *
 * Exported because the order is the whole thing: the secret is part of the
 * *key* of the first HMAC and never of its message. Getting that backwards
 * produces a signature AWS rejects, which reads as a dead credential.
 */
export function awsSigningKey(secretKey: string, dateStamp: string, region = 'us-east-1', service = 'sts'): Buffer {
  let key: Buffer | string = `AWS4${secretKey}`;
  for (const part of [dateStamp, region, service, 'aws4_request']) {
    key = createHmac('sha256', key).update(part).digest();
  }
  return key as Buffer;
}

/** The signed AWS `GetCallerIdentity` probe. */
function awsProbe(): Probe {
  return async (input, context) => {
    const secretKey = input.components?.['arniko.secret.aws-secret-access-key'];
    const accessKeyId = input.secret;
    if (secretKey === undefined) {
      return { status: 'unknown', reason: 'the access key id was found without its secret, so there is nothing to sign with' };
    }
    const sessionToken = input.components?.['arniko.secret.aws-session-token'];

    const host = 'sts.amazonaws.com';
    const region = 'us-east-1';
    const service = 'sts';
    const body = 'Action=GetCallerIdentity&Version=2011-06-15';
    const now = new Date();
    const amzDate = `${now.toISOString().replace(/[-:]/g, '').split('.')[0]}Z`;
    const dateStamp = amzDate.slice(0, 8);
    const contentType = 'application/x-www-form-urlencoded; charset=utf-8';

    const headerNames = ['content-type', 'host', 'x-amz-date'];
    if (sessionToken !== undefined) headerNames.push('x-amz-security-token');
    headerNames.sort();
    const canonicalHeaders = headerNames
      .map((name) => {
        if (name === 'content-type') return `${name}:${contentType}\n`;
        if (name === 'host') return `${name}:${host}\n`;
        if (name === 'x-amz-date') return `${name}:${amzDate}\n`;
        return `${name}:${sessionToken}\n`;
      })
      .join('');

    const payloadHash = createHash('sha256').update(body).digest('hex');
    const canonicalRequest = ['POST', '/', '', canonicalHeaders, headerNames.join(';'), payloadHash].join('\n');
    const scope = `${dateStamp}/${region}/${service}/aws4_request`;
    const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, createHash('sha256').update(canonicalRequest).digest('hex')].join('\n');
    const signingKey = awsSigningKey(secretKey, dateStamp, region, service);
    const signature = createHmac('sha256', signingKey).update(stringToSign).digest('hex');
    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${headerNames.join(';')}, Signature=${signature}`;

    const headers: Record<string, string> = {
      'content-type': contentType,
      'x-amz-date': amzDate,
      authorization,
    };
    if (sessionToken !== undefined) headers['x-amz-security-token'] = sessionToken;

    const response = await request(`https://${host}/`, { method: 'POST', headers, body }, context);
    if (response === null) {
      return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    }
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);

    const awsSecrets = componentSecrets(input);
    // A 429 or 5xx is not a verdict about the credential, even when its body
    // happens to contain the string a real expiry does.
    const transport = transportOutcome(response.status, input.secret, response.body, ...awsSecrets);
    if (transport) return transport;

    const arn = /<Arn>([^<]+)<\/Arn>/.exec(response.body)?.[1];
    const account = /<Account>([^<]+)<\/Account>/.exec(response.body)?.[1];
    if (response.status === 200 && arn !== undefined) {
      return accepted({ arn, ...(account ? { account } : {}) });
    }
    if (/ExpiredToken/.test(response.body)) return expired();
    if (response.status === 403 || response.status === 401) {
      // The code the provider actually returned. Reporting a fixed
      // `InvalidClientTokenId` would name a reason the response may not hold.
      const code = /<Code>([^<]+)<\/Code>/.exec(response.body)?.[1] ?? `HTTP ${response.status}`;
      return {
        status: 'invalid',
        reason: scrub(`the provider refused the credential: ${code}`, input.secret, ...awsSecrets),
      };
    }
    return {
      status: 'unknown',
      reason: scrub(
        `the provider answered ${response.status} without an identity`,
        input.secret,
        ...awsSecrets
      ),
    };
  };
}

function jsonProbe(
  url: string,
  headers: (secret: string) => Record<string, string>,
  read: (parsed: Record<string, unknown>) => ValidationOutcome | null
): Probe {
  return bearerProbe(url, headers, (response, secret) => {
    if (response.status === 401 || response.status === 403) return refused(secret, 'the credential was rejected');
    if (response.status !== 200) {
      return { status: 'unknown', reason: scrub(`the provider answered ${response.status}`, secret) };
    }
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(response.body) as Record<string, unknown>;
    } catch {
      return { status: 'unknown', reason: 'the provider answered 200 with a body that is not JSON' };
    }
    return read(parsed) ?? { status: 'unknown', reason: 'the provider accepted the request without saying whether the credential is live' };
  });
}

/**
 * The one host each probe may talk to, as data.
 *
 * It lives in a table rather than inside each probe so a reviewer — and the
 * test that asserts it — can read every endpoint in one place. Nothing here is
 * built from a finding, so no rule can point a credential at a host of its
 * choosing, and no entry carries a placeholder for the value: the credential
 * travels in a header.
 */
export const PROBE_ENDPOINTS: Readonly<Record<string, string>> = {
  aws: 'https://sts.amazonaws.com/',
  github: 'https://api.github.com/user',
  gitlab: 'https://gitlab.com/api/v4/user',
  slack: 'https://slack.com/api/auth.test',
  stripe: 'https://api.stripe.com/v1/balance',
  sendgrid: 'https://api.sendgrid.com/v3/scopes',
  openai: 'https://api.openai.com/v1/models',
  anthropic: 'https://api.anthropic.com/v1/models',
  npm: 'https://registry.npmjs.org/-/whoami',
  dockerhub: 'https://hub.docker.com/v2/user',
  digitalocean: 'https://api.digitalocean.com/v2/account',
  mailgun: 'https://api.mailgun.net/v4/domains?limit=1',
  buildkite: 'https://api.buildkite.com/v2/user',
  circleci: 'https://circleci.com/api/v2/me',
  cloudflare: 'https://api.cloudflare.com/client/v4/user/tokens/verify',
  cohere: 'https://api.cohere.com/v1/models',
  datadog: 'https://api.datadoghq.com/api/v1/validate',
  figma: 'https://api.figma.com/v1/me',
  groq: 'https://api.groq.com/openai/v1/models',
  heroku: 'https://api.heroku.com/account',
  huggingface: 'https://huggingface.co/api/whoami-v2',
  linear: 'https://api.linear.app/graphql',
  notion: 'https://api.notion.com/v1/users/me',
  openrouter: 'https://openrouter.ai/api/v1/key',
  postmark: 'https://api.postmarkapp.com/server',
  replicate: 'https://api.replicate.com/v1/account',
  snyk: 'https://api.snyk.io/v1/user/me',
  square: 'https://connect.squareup.com/v2/locations',
  terraform: 'https://app.terraform.io/api/v2/account/details',
};

const PROBES: Record<string, Probe> = {
  aws: awsProbe(),

  github: jsonProbe(
    'https://api.github.com/user',
    (secret) => ({ Authorization: `Bearer ${secret}`, Accept: 'application/vnd.github+json', 'User-Agent': 'arniko' }),
    (parsed) =>
      typeof parsed['login'] === 'string' ? accepted({ login: parsed['login'] }) : null
  ),

  gitlab: jsonProbe(
    'https://gitlab.com/api/v4/user',
    (secret) => ({ 'PRIVATE-TOKEN': secret, Accept: 'application/json', 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['username'] === 'string' ? accepted({ username: parsed['username'] }) : null)
  ),

  slack: async (input, context) => {
    const response = await request(
      'https://slack.com/api/auth.test',
      { method: 'POST', headers: { Authorization: `Bearer ${input.secret}`, 'Content-Type': 'application/x-www-form-urlencoded' }, body: '' },
      context
    );
    if (response === null) return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    // Slack answers 200 for a bad token, with `ok: false` in the body. Reading
    // the status alone would call every dead token live.
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    let parsed: { ok?: boolean; team?: string; user?: string; error?: string };
    try {
      parsed = JSON.parse(response.body) as { ok?: boolean; team?: string; user?: string; error?: string };
    } catch {
      return { status: 'unknown', reason: 'the provider answered with a body that is not JSON' };
    }
    if (parsed.ok === true) {
      return accepted({ team: parsed.team ?? 'unknown', user: parsed.user ?? 'unknown' });
    }
    if (parsed.error === 'token_expired' || parsed.error === 'token_revoked') return expired();
    if (parsed.error === 'invalid_auth' || parsed.error === 'not_authed' || parsed.error === 'account_inactive') {
      return refused(input.secret, parsed.error);
    }
    return { status: 'unknown', reason: scrub(`Slack answered ${parsed.error ?? 'without a verdict'}`, input.secret) };
  },

  stripe: jsonProbe(
    'https://api.stripe.com/v1/balance',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (parsed['object'] === 'balance' ? accepted({ object: 'balance' }) : null)
  ),

  sendgrid: jsonProbe(
    'https://api.sendgrid.com/v3/scopes',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (Array.isArray(parsed['scopes']) ? accepted({ scopes: String(parsed['scopes'].length) }) : null)
  ),

  openai: jsonProbe(
    'https://api.openai.com/v1/models',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (Array.isArray(parsed['data']) ? accepted({ models: String(parsed['data'].length) }) : null)
  ),

  anthropic: jsonProbe(
    'https://api.anthropic.com/v1/models',
    (secret) => ({ 'x-api-key': secret, 'anthropic-version': '2023-06-01', 'User-Agent': 'arniko' }),
    (parsed) => (Array.isArray(parsed['data']) ? accepted({ models: String(parsed['data'].length) }) : null)
  ),

  npm: async (input, context) => {
    const response = await request(
      'https://registry.npmjs.org/-/whoami',
      { method: 'GET', headers: { Authorization: `Bearer ${input.secret}`, 'User-Agent': 'arniko' } },
      context
    );
    if (response === null) return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    if (response.status === 401 || response.status === 403) return refused(input.secret, 'the registry rejected the token');
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    try {
      const parsed = JSON.parse(response.body) as { username?: string };
      if (typeof parsed.username === 'string') return accepted({ username: parsed.username });
    } catch {
      // Falls through to the shared reading below.
    }
    return { status: 'unknown', reason: scrub(`the registry answered ${response.status}`, input.secret) };
  },

  dockerhub: jsonProbe(
    'https://hub.docker.com/v2/user',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['username'] === 'string' ? accepted({ username: parsed['username'] }) : null)
  ),

  digitalocean: jsonProbe(
    'https://api.digitalocean.com/v2/account',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => {
      const account = parsed['account'] as { email?: string } | undefined;
      return account?.email ? accepted({ email: account.email }) : null;
    }
  ),

  mailgun: async (input, context) => {
    const response = await request(
      'https://api.mailgun.net/v4/domains?limit=1',
      {
        method: 'GET',
        headers: { Authorization: `Basic ${Buffer.from(`api:${input.secret}`).toString('base64')}`, 'User-Agent': 'arniko' },
      },
      context
    );
    if (response === null) return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    if (response.status === 401 || response.status === 403) return refused(input.secret, 'the provider rejected the key');
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    try {
      const parsed = JSON.parse(response.body) as { items?: unknown[] };
      if (Array.isArray(parsed.items)) return accepted({ domains: String(parsed.items.length) });
    } catch {
      // Falls through.
    }
    return { status: 'unknown', reason: scrub(`the provider answered ${response.status}`, input.secret) };
  },

  // The rest of this table is one shape: a documented "who am I" endpoint, the
  // credential in a header, and one field in the body that only a live
  // credential can populate. Each is a plain read of the caller's own account,
  // which is what these APIs publish for exactly this purpose.

  buildkite: jsonProbe(
    'https://api.buildkite.com/v2/user',
    (secret) => ({ Authorization: `Bearer ${secret}`, Accept: 'application/json', 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['id'] === 'string' ? accepted({ user: String(parsed['name'] ?? parsed['id']) }) : null)
  ),

  circleci: jsonProbe(
    'https://circleci.com/api/v2/me',
    (secret) => ({ 'Circle-Token': secret, Accept: 'application/json', 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['login'] === 'string' ? accepted({ login: parsed['login'] }) : null)
  ),

  cloudflare: async (input, context) => {
    const response = await request(
      'https://api.cloudflare.com/client/v4/user/tokens/verify',
      { method: 'GET', headers: { Authorization: `Bearer ${input.secret}`, 'User-Agent': 'arniko' } },
      context
    );
    if (response === null) return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    if (response.status === 401 || response.status === 403) return refused(input.secret, 'the provider rejected the token');
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    let parsed: { success?: boolean; result?: { status?: string }; errors?: Array<{ code?: number; message?: string }> };
    try {
      parsed = JSON.parse(response.body) as typeof parsed;
    } catch {
      return { status: 'unknown', reason: 'the provider answered with a body that is not JSON' };
    }
    if (parsed.result?.status === 'active') return accepted({ status: 'active' });
    // Cloudflare answers 200 for a dead token with `success: false`, so the
    // status alone would call it live.
    if (parsed.success === false) {
      const code = parsed.errors?.[0]?.code;
      const message = parsed.errors?.[0]?.message ?? 'no reason given';
      if (code === 1000 || code === 9109 || code === 1001) return refused(input.secret, message);
      return { status: 'unknown', reason: scrub(message, input.secret) };
    }
    const status = parsed.result?.status;
    if (status === 'expired' || status === 'disabled') return expired();
    return { status: 'unknown', reason: scrub(`the provider reported the token as ${status ?? 'unknown'}`, input.secret) };
  },

  cohere: jsonProbe(
    'https://api.cohere.com/v1/models',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (Array.isArray(parsed['models']) ? accepted({ models: String(parsed['models'].length) }) : null)
  ),

  datadog: async (input, context) => {
    const response = await request(
      'https://api.datadoghq.com/api/v1/validate',
      { method: 'GET', headers: { 'DD-API-KEY': input.secret, 'User-Agent': 'arniko' } },
      context
    );
    if (response === null) return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    if (response.status === 401 || response.status === 403) return refused(input.secret, 'the provider rejected the key');
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    let parsed: { valid?: boolean };
    try {
      parsed = JSON.parse(response.body) as { valid?: boolean };
    } catch {
      return { status: 'unknown', reason: 'the provider answered with a body that is not JSON' };
    }
    if (parsed.valid === true) return accepted({ valid: 'true' });
    if (parsed.valid === false) return refused(input.secret, 'the provider answered that the key is not valid');
    return { status: 'unknown', reason: 'the provider accepted the request without saying whether the key is live' };
  },

  figma: jsonProbe(
    'https://api.figma.com/v1/me',
    (secret) => ({ 'X-Figma-Token': secret, 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['id'] === 'string' ? accepted({ user: String(parsed['handle'] ?? parsed['id']) }) : null)
  ),

  groq: jsonProbe(
    'https://api.groq.com/openai/v1/models',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (Array.isArray(parsed['data']) ? accepted({ models: String(parsed['data'].length) }) : null)
  ),

  heroku: jsonProbe(
    'https://api.heroku.com/account',
    (secret) => ({
      Authorization: `Bearer ${secret}`,
      Accept: 'application/vnd.heroku+json; version=3',
      'User-Agent': 'arniko',
    }),
    (parsed) => (typeof parsed['email'] === 'string' ? accepted({ email: parsed['email'] }) : null)
  ),

  huggingface: jsonProbe(
    'https://huggingface.co/api/whoami-v2',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['name'] === 'string' ? accepted({ user: parsed['name'] }) : null)
  ),

  linear: async (input, context) => {
    // Linear takes its key as the whole Authorization header, with no scheme.
    // The query is a fixed literal: the credential is never part of a message.
    const response = await request(
      'https://api.linear.app/graphql',
      {
        method: 'POST',
        headers: { Authorization: input.secret, 'Content-Type': 'application/json', 'User-Agent': 'arniko' },
        body: JSON.stringify({ query: '{ viewer { id name } }' }),
      },
      context
    );
    if (response === null) return { status: 'unknown', reason: 'the run exhausted its validation request budget' };
    if (response.status >= 300 && response.status < 400) return redirectOutcome(input.secret);
    if (response.status === 401 || response.status === 403) return refused(input.secret, 'the provider rejected the key');
    const transport = transportOutcome(response.status, input.secret, response.body);
    if (transport) return transport;
    let parsed: { data?: { viewer?: { id?: string; name?: string } }; errors?: Array<{ message?: string }> };
    try {
      parsed = JSON.parse(response.body) as typeof parsed;
    } catch {
      return { status: 'unknown', reason: 'the provider answered with a body that is not JSON' };
    }
    const viewer = parsed.data?.viewer;
    if (typeof viewer?.id === 'string') return accepted({ user: String(viewer.name ?? viewer.id) });
    if (Array.isArray(parsed.errors) && parsed.errors.length > 0) {
      return refused(input.secret, parsed.errors[0]?.message ?? 'no reason given');
    }
    return { status: 'unknown', reason: 'the provider answered without a viewer' };
  },

  notion: jsonProbe(
    'https://api.notion.com/v1/users/me',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'Notion-Version': '2022-06-28', 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['id'] === 'string' ? accepted({ bot: parsed['id'] }) : null)
  ),

  openrouter: jsonProbe(
    'https://openrouter.ai/api/v1/key',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (parsed['data'] !== undefined ? accepted({ key: 'recognised' }) : null)
  ),

  postmark: jsonProbe(
    'https://api.postmarkapp.com/server',
    (secret) => ({ 'X-Postmark-Server-Token': secret, Accept: 'application/json', 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['ID'] === 'number' || typeof parsed['Name'] === 'string' ? accepted({ server: String(parsed['Name'] ?? parsed['ID']) }) : null)
  ),

  replicate: jsonProbe(
    'https://api.replicate.com/v1/account',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['username'] === 'string' ? accepted({ username: parsed['username'] }) : null)
  ),

  snyk: jsonProbe(
    'https://api.snyk.io/v1/user/me',
    (secret) => ({ Authorization: `token ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => (typeof parsed['username'] === 'string' || typeof parsed['id'] === 'string' ? accepted({ user: String(parsed['username'] ?? parsed['id']) }) : null)
  ),

  square: jsonProbe(
    'https://connect.squareup.com/v2/locations',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'Square-Version': '2024-01-18', 'User-Agent': 'arniko' }),
    (parsed) => (Array.isArray(parsed['locations']) ? accepted({ locations: String(parsed['locations'].length) }) : null)
  ),

  terraform: jsonProbe(
    'https://app.terraform.io/api/v2/account/details',
    (secret) => ({ Authorization: `Bearer ${secret}`, 'User-Agent': 'arniko' }),
    (parsed) => {
      const data = parsed['data'] as { attributes?: { username?: string } } | undefined;
      const username = data?.attributes?.username;
      return typeof username === 'string' ? accepted({ username }) : null;
    }
  ),
};

/**
 * Whether a probe exists for a rule's `validate:` key.
 *
 * An own-property check, not `in`: `toString` and `constructor` are on every
 * object, so `in` would answer yes for a rule that names a prototype member and
 * the scan would report that credential with no verdict at all.
 */
export function hasProbe(key: string): boolean {
  return Object.hasOwn(PROBES, key);
}

/**
 * Probes one credential.
 *
 * An unknown key, a thrown transport error and a missing component all become a
 * stated `error` or `unknown` rather than an exception: one unreachable provider
 * must not turn a scan into a failed run.
 */
export async function validateSecret(key: string, input: ProbeInput, context: ProbeContext): Promise<ValidationOutcome> {
  const probe = hasProbe(key) ? PROBES[key] : undefined;
  if (!probe) {
    return { status: 'error', reason: `no probe is registered for '${key}'` };
  }
  try {
    return await probe(input, context);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { status: 'error', reason: scrub(`the probe failed: ${message}`, input.secret, ...componentSecrets(input)) };
  }
}

/** The providers this build can ask. */
export function probeProviders(): string[] {
  return Object.keys(PROBES).sort();
}
