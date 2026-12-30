/**
 * The public client-key context filter (rubric v1.1).
 *
 * A public client-side key is not a secret. Firebase web and Android client API
 * keys, Google installed-app and desktop OAuth client secrets, and public
 * analytics, maps and CrUX keys ship in every client build by design. The cases
 * that matter are the two edges: a public client context must be excluded, and
 * a server-side or service-account credential must stay reported. A context
 * that does not decide also stays reported.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  FIREBASE_CLIENT_SIGNALS,
  PUBLIC_CLIENT_KEY_EXCLUSION,
  classifyPublicClientKey,
  excludePublicClientKeyFindings,
  isPublicClientKeyFinding,
  type PublicClientKeyCandidate,
} from '../../src/triage/index.js';

const FIXTURES = fileURLToPath(new URL('../fixtures/triage/public-client-keys/', import.meta.url));

// The synthetic credentials are assembled at runtime so the repository does not
// carry a literal that GitHub push protection blocks.
const AIZA = `AIza${'SyntheticKey0123456789AbCdEfGhIjKlm'}`;
const OAUTH_SECRET = ['GOCSPX', 'AbCdEfGhIjKlMnOpQrStUvWxYz12'].join('-');

const read = (name: string): string =>
  readFileSync(`${FIXTURES}${name}`, 'utf8').replaceAll('__SYNTHETIC_OAUTH_SECRET__', OAUTH_SECRET);

function classify(name: string, rule: string, file = name, needle?: string) {
  const text = read(name);
  const marker = needle ?? (text.includes('GOCSPX-') ? 'GOCSPX-' : text.includes('AIza') ? 'AIza' : 'eyJ');
  const lines = text.split(/\r?\n/);
  const alertIndex = lines.findIndex((line) => line.includes(marker));
  expect(alertIndex, `${name} has no line with ${marker}`).toBeGreaterThanOrEqual(0);
  return classifyPublicClientKey({ lines, alertIndex, file, rule });
}

const jwt = (payload: Record<string, unknown>): string =>
  `${Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.c2lnbmF0dXJl`;

describe('classifyPublicClientKey — public client keys', () => {
  it('excludes a Firebase web config API key', () => {
    const verdict = classify('firebase-web-config.ts', 'arniko.secret.gcp-api-key');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('firebase-web-android-api-key');
  });

  it('excludes a google-services.json Android client key', () => {
    const verdict = classify('google-services.json', 'arniko.secret.gcp-api-key');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('firebase-web-android-api-key');
  });

  it('excludes a GoogleService-Info.plist iOS client key', () => {
    const verdict = classify('GoogleService-Info.plist', 'arniko.secret.gcp-api-key');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('firebase-web-android-api-key');
  });

  it('excludes a firebaseApiKey in a provider registry', () => {
    const verdict = classify('firebase-api-key-registry.js', 'arniko.secret.gcp-api-key', 'open-sse/providers/registry/windsurf.js');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('firebase-web-android-api-key');
  });

  it('excludes a Firebase client key beside a URL that names a backend path', () => {
    const lines = [
      'export const provider = {',
      "  id: 'windsurf',",
      '  oauth: {',
      `    firebaseApiKey: '${AIZA}',`,
      "    quotaUrl: 'https://example.test/_backend/quota',",
      '  },',
      '};',
    ];
    const verdict = classifyPublicClientKey({
      lines,
      alertIndex: 3,
      file: 'open-sse/providers/registry/windsurf.js',
      rule: 'arniko.secret.gcp-api-key',
    });
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('firebase-web-android-api-key');
  });

  it('excludes a maps client key in an HTML bundle', () => {
    const verdict = classify('maps-client.html', 'arniko.secret.gcp-api-key');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('public-analytics-maps-crux-key');
  });

  it('excludes a public analytics key in a client bundle', () => {
    const verdict = classify('analytics-client.js', 'arniko.secret.gcp-api-key');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('public-analytics-maps-crux-key');
  });

  it('excludes a Google installed-app OAuth client secret', () => {
    const verdict = classify('client_secret_installed.json', 'arniko.secret.gcp-oauth-client-secret');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('google-installed-app-oauth-client-secret');
  });

  it('excludes a Google OAuth client secret in a CLI provider registry entry', () => {
    const verdict = classify(
      'provider-registry-oauth.js',
      'arniko.secret.gcp-oauth-client-secret',
      'open-sse/providers/registry/gemini-cli.js',
    );
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('google-installed-app-oauth-client-secret');
  });

  it('excludes a Supabase anon JWT by its issuer and payload role', () => {
    const lines = [`const supabaseAnonKey = '${jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 2000000000 })}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/client.ts', rule: 'arniko.secret.jwt' });
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('supabase-anon-key');
  });

  it('excludes a Google API key matched by the generic rule when the value is a client key', () => {
    const verdict = classify('firebase-web-config.ts', 'arniko.secret.generic-api-key');
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('firebase-web-android-api-key');
  });

  it('excludes a client-side env assignment on the alert line', () => {
    const lines = [`export const NEXT_PUBLIC_MAPS_KEY = '${AIZA}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/config.ts', rule: 'arniko.secret.gcp-api-key' });
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('client-side-env-key');
  });

  it('excludes a client-side env assignment whose value is on the next line', () => {
    const lines = ['export const NEXT_PUBLIC_FIREBASE_API_KEY =', `  '${AIZA}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 1, file: 'src/config.ts', rule: 'arniko.secret.gcp-api-key' });
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('client-side-env-key');
  });
});

describe('classifyPublicClientKey — server-side credentials stay reported', () => {
  it('keeps a web OAuth client secret', () => {
    const verdict = classify('client_secret_web.json', 'arniko.secret.gcp-oauth-client-secret');
    expect(verdict.role).toBe('server');
  });

  it('keeps a service-account JSON', () => {
    const verdict = classify('service-account.json', 'arniko.secret.gcp-api-key', 'service-account.json', 'AIza');
    expect(verdict.role).toBe('server');
  });

  it('keeps a server-side Google API key with no client signal', () => {
    const verdict = classify('server-api-key.ts', 'arniko.secret.gcp-api-key');
    expect(verdict.role).toBe('unknown');
  });

  it('keeps a Google OAuth client secret with no installed-app signal', () => {
    const verdict = classify('server-env.ts', 'arniko.secret.gcp-oauth-client-secret');
    expect(verdict.role).toBe('unknown');
  });

  it('keeps a Supabase service_role JWT', () => {
    const lines = [`const supabaseServiceKey = '${jwt({ iss: 'supabase', role: 'service_role', iat: 1700000000, exp: 2000000000 })}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/server.ts', rule: 'arniko.secret.jwt' });
    expect(verdict.role).toBe('server');
  });

  it('keeps a JWT whose payload does not name a public client role', () => {
    const lines = [`const token = '${jwt({ iss: 'example', role: 'user', iat: 1700000000, exp: 2000000000 })}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/app.ts', rule: 'arniko.secret.jwt' });
    expect(verdict.role).toBe('unknown');
  });

  it('keeps a non-Supabase JWT whose payload names an anon role', () => {
    const lines = [`const token = '${jwt({ iss: 'example', role: 'anon', iat: 1700000000, exp: 2000000000 })}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/app.ts', rule: 'arniko.secret.jwt' });
    expect(verdict.role).toBe('unknown');
  });

  it('keeps a web OAuth client secret stored under a CLI path', () => {
    const lines = [`export const GOOGLE_CLIENT_SECRET = '${OAUTH_SECRET}';`];
    const verdict = classifyPublicClientKey({
      lines,
      alertIndex: 0,
      file: 'apps/cli/src/config.ts',
      rule: 'arniko.secret.gcp-oauth-client-secret',
    });
    expect(verdict.role).toBe('unknown');
  });

  it('keeps a provider registry OAuth secret with no installed-app evidence', () => {
    const lines = [
      'export const provider = {',
      "  id: 'web-dashboard',",
      '  oauth: {',
      `    clientSecret: '${OAUTH_SECRET}',`,
      '  },',
      '};',
    ];
    const verdict = classifyPublicClientKey({
      lines,
      alertIndex: 3,
      file: 'open-sse/providers/registry/dashboard.js',
      rule: 'arniko.secret.gcp-oauth-client-secret',
    });
    expect(verdict.role).toBe('unknown');
  });
});

describe('classifyPublicClientKey — evidence is bound to the reported value', () => {
  it('keeps a restricted key beside an unrelated public client env name', () => {
    const lines = [
      'const NEXT_PUBLIC_MAPS_KEY = readBrowserKey();',
      `export const RESTRICTED_DEVTOOLS_API_KEY = '${AIZA}';`,
    ];
    const verdict = classifyPublicClientKey({
      lines,
      alertIndex: 1,
      file: 'src/server/config.ts',
      rule: 'arniko.secret.gcp-api-key',
    });
    expect(verdict.role).toBe('unknown');
  });

  it('keeps a restricted key on a sibling field of a public client env name', () => {
    const lines = [
      'export const config = {',
      `  NEXT_PUBLIC_MAPS_KEY: '${AIZA}',`,
      `  RESTRICTED_DEVTOOLS_API_KEY: '${AIZA}',`,
      '};',
    ];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 2, file: 'src/config.ts', rule: 'arniko.secret.gcp-api-key' });
    expect(verdict.role).toBe('unknown');
  });

  it('leaves an alert line with two candidate values undecided', () => {
    const lines = [`const keys = { public: '${AIZA}', server: '${AIZA}' };`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/config.ts', rule: 'arniko.secret.gcp-api-key' });
    expect(verdict.role).toBe('unknown');
  });

  it('leaves a generic finding on a line with two candidate values undecided', () => {
    const lines = [`const keys = { maps: '${AIZA}', other: '${jwt({ iss: 'supabase', role: 'anon' })}' };`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/config.ts', rule: 'arniko.secret.generic-api-key' });
    expect(verdict.role).toBe('unknown');
  });

  it('classifies each Firebase client signal on its own', () => {
    const samples: Record<string, string> = {
      'firebase-config': `export const firebaseConfig = { apiKey: '${AIZA}' };`,
      'firebase-initialize-app': `firebase.initializeApp({ apiKey: '${AIZA}' });`,
      'firebase-api-key-field': `export const provider = { firebaseApiKey: '${AIZA}' };`,
      'firebase-sign-in-url': `export const auth = { firebaseSignInUrl: 'https://example.test/signin', key: '${AIZA}' };`,
      'firebase-client-host': `export const config = { apiKey: '${AIZA}', host: 'demo-app.firebaseapp.com' };`,
      'firebase-app-id': `export const config = { apiKey: '${AIZA}', mobilesdk_app_id: '1:123456789012:android:abcdef' };`,
      'firebase-auth-domain': `export const config = { apiKey: '${AIZA}', authDomain: 'demo-app.example.test' };`,
      'firebase-core-config': `export const config = { apiKey: '${AIZA}', client: 'FirebaseCore-web' };`,
    };
    for (const signal of FIREBASE_CLIENT_SIGNALS) {
      const source = samples[signal.name];
      expect(source, signal.name).toBeDefined();
      const matched = FIREBASE_CLIENT_SIGNALS.filter((candidate) => candidate.pattern.test(source as string)).map(
        (candidate) => candidate.name,
      );
      expect(matched, signal.name).toEqual([signal.name]);
      const verdict = classifyPublicClientKey({
        lines: [source as string],
        alertIndex: 0,
        file: 'src/config.ts',
        rule: 'arniko.secret.gcp-api-key',
      });
      expect(verdict.role, signal.name).toBe('public_client');
    }
  });
});

describe('excludePublicClientKeyFindings', () => {
  const sources: Record<string, string> = {
    'src/firebase.ts': read('firebase-web-config.ts'),
    'src/server.ts': read('server-api-key.ts'),
    'src/web-client.json': read('client_secret_web.json'),
  };
  const readSource = (file: string): string | null => sources[file] ?? null;

  const findings: Array<PublicClientKeyCandidate & { file: string; line: number; ruleId: string; proof?: unknown }> = [
    { file: 'src/firebase.ts', line: 2, ruleId: 'arniko.secret.gcp-api-key', proof: { kind: 'proof' } },
    { file: 'src/server.ts', line: 1, ruleId: 'arniko.secret.gcp-api-key' },
    { file: 'src/web-client.json', line: 6, ruleId: 'arniko.secret.gcp-oauth-client-secret' },
    { file: 'src/missing.ts', line: 1, ruleId: 'arniko.secret.gcp-api-key' },
    { file: 'src/firebase.ts', line: 2, ruleId: 'arniko.secret.openai-key' },
  ];

  it('marks a public client key as excluded by the public-client-key rule', () => {
    const out = excludePublicClientKeyFindings(findings, readSource);
    expect(out[0]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: PUBLIC_CLIENT_KEY_EXCLUSION });
    expect(out[0]?.proof).toBeUndefined();
  });

  it('keeps server-side, unknown, unreadable and non-governed findings reported', () => {
    const out = excludePublicClientKeyFindings(findings, readSource);
    expect(out[1]).not.toHaveProperty('exclusion');
    expect(out[2]).not.toHaveProperty('exclusion');
    expect(out[3]).not.toHaveProperty('exclusion');
    expect(out[4]).not.toHaveProperty('exclusion');
  });

  it('does not mutate the findings it was given', () => {
    const input = findings.map((finding) => ({ ...finding }));
    excludePublicClientKeyFindings(input, readSource);
    expect(input[0]).not.toHaveProperty('exclusion');
    expect(input[0]?.proof).toEqual({ kind: 'proof' });
  });

  it('keeps an exclusion another rule already set', () => {
    const existing = { kind: 'exclusion_rule', ref: 'policy-rule-1' };
    const out = excludePublicClientKeyFindings([{ file: 'src/firebase.ts', line: 2, ruleId: 'arniko.secret.gcp-api-key', exclusion: existing }], readSource);
    expect(out[0]?.exclusion).toEqual(existing);
  });

  it('keeps a finding a policy rule escalated', () => {
    const out = excludePublicClientKeyFindings(
      [{ file: 'src/firebase.ts', line: 2, ruleId: 'arniko.secret.gcp-api-key', metadata: { policyEscalated: true } }],
      readSource,
    );
    expect(out[0]).not.toHaveProperty('exclusion');
  });

  it('governs Google, Supabase JWT and generic credential rules only', () => {
    expect(isPublicClientKeyFinding({ ruleId: 'arniko.secret.gcp-api-key' })).toBe(true);
    expect(isPublicClientKeyFinding({ ruleId: 'arniko.secret.gcp-oauth-client-secret' })).toBe(true);
    expect(isPublicClientKeyFinding({ ruleId: 'arniko.secret.jwt' })).toBe(true);
    expect(isPublicClientKeyFinding({ ruleId: 'arniko.secret.generic-api-key' })).toBe(true);
    expect(isPublicClientKeyFinding({ ruleId: 'arniko.secret.openai-key' })).toBe(false);
    expect(isPublicClientKeyFinding({ ruleId: 'arniko.secret.private-key-block' })).toBe(false);
  });
});

describe('classifyPublicClientKey — Supabase issuer matching', () => {
  it('accepts a project issuer hosted under supabase.co', () => {
    const lines = [`const key = '${jwt({ iss: 'https://abc.supabase.co/auth/v1', role: 'anon' })}';`];
    const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/client.ts', rule: 'arniko.secret.jwt' });
    expect(verdict.role).toBe('public_client');
    expect(verdict.kind).toBe('supabase-anon-key');
  });

  it('does not accept a spoofed issuer containing the word supabase', () => {
    for (const iss of ['https://evil.com/supabase', 'attacker.supabase.co.evil.com', 'supabase.evil']) {
      const lines = [`const key = '${jwt({ iss, role: 'anon' })}';`];
      const verdict = classifyPublicClientKey({ lines, alertIndex: 0, file: 'src/client.ts', rule: 'arniko.secret.jwt' });
      expect(verdict.role, iss).toBe('unknown');
    }
  });
});
