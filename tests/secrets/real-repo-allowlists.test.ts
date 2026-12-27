/**
 * The allowlists added after the 32-repository precision study.
 *
 * Every alert the study's default install produced for the credential pack was
 * a false positive: placeholder passwords in URLs, keys generated for tests,
 * and synthetic tokens in test files. Each allowlist below is pinned by a case
 * that must stay suppressed and a twin in application source that must still
 * report, so a suppression cannot quietly become a blind spot.
 */

import { describe, expect, it } from 'vitest';
import { loadSecretPack } from '../../src/secrets/pack.js';
import { detectText } from '../../src/secrets/detect.js';

const pack = loadSecretPack();

function reported(text: string, file: string): string[] {
  return detectText(text, file, pack)
    .filter((entry) => entry.suppressed === null)
    .map((entry) => entry.match.rule.id);
}

const LIVE_URL = 'DATABASE_URL=https://svc:s3cr3tP4ss@db.internal/app\n';
const PLACEHOLDER_URL = 'DATABASE_URL=https://user:pass@example.com/app\n';
const PRIVATE_KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n';
const GITHUB_TOKEN = 'GITHUB_TOKEN=ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU\n';
const FINE_GRAINED_TOKEN = 'GITHUB_TOKEN=github_pat_' + 'A1b2C3d4E5f6G7h8I9j0K1' + '_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3h2G1f0E9d8C7b6A5z4Y3x2W1v' + '\n';
const ADYEN_KEY = 'ADYEN_API_KEY=AQE' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0\n';

describe('basic-auth URL passwords', () => {
  it('still reports a live-looking password in application source', () => {
    expect(reported(LIVE_URL, 'src/config.ts')).toContain('arniko.secret.basic-auth-url-password');
  });

  it('suppresses a placeholder password', () => {
    expect(reported(PLACEHOLDER_URL, 'src/config.ts')).not.toContain('arniko.secret.basic-auth-url-password');
  });

  it('suppresses a live-looking URL in a test, fixture or documentation path', () => {
    for (const file of ['tests/config.test.ts', 'testdata/config.env', 'docs/setup.md', 'examples/app.js', 'CHANGELOG.md']) {
      expect(reported(LIVE_URL, file), file).not.toContain('arniko.secret.basic-auth-url-password');
    }
  });

  it('suppresses an example host and an example email user', () => {
    expect(reported('url = "https://user:s3cr3tP4ss@example.org/app"\n', 'src/app.py')).not.toContain('arniko.secret.basic-auth-url-password');
    expect(reported('url = "HTTPS://jo%40email.com:a%20secret@müller.de:1234/pa%20th"\n', 'src/_urls.py')).not.toContain('arniko.secret.basic-auth-url-password');
  });
});

describe('private keys, tokens and connection strings in test paths', () => {
  it('still reports a private key in application source', () => {
    expect(reported(PRIVATE_KEY, 'src/signing.pem')).toContain('arniko.secret.private-key-block');
  });

  it('suppresses a private key in a test or fixture path', () => {
    for (const file of ['tests/key.pem', 'testdata/cert/key.pem', '_fixture/certs/key.pem']) {
      expect(reported(PRIVATE_KEY, file), file).not.toContain('arniko.secret.private-key-block');
    }
  });

  it('still reports a GitHub token in application source', () => {
    expect(reported(GITHUB_TOKEN, 'src/config.ts')).toContain('arniko.secret.github-token');
  });

  it('suppresses a GitHub token in a test path', () => {
    expect(reported(GITHUB_TOKEN, 'tests/Composer/Test/IO/BaseIOTest.php')).not.toContain('arniko.secret.github-token');
  });

  it('still reports a fine-grained GitHub token in application source', () => {
    expect(reported(FINE_GRAINED_TOKEN, 'src/config.ts')).toContain('arniko.secret.github-fine-grained-token');
  });

  it('suppresses a fine-grained GitHub token in a test path', () => {
    expect(reported(FINE_GRAINED_TOKEN, 'tests/config.test.ts')).not.toContain('arniko.secret.github-fine-grained-token');
  });

  it('still reports an Adyen key in application source', () => {
    expect(reported(ADYEN_KEY, 'src/payments.ts')).toContain('arniko.secret.adyen-api-key');
  });

  it('suppresses an Adyen-shaped value in a test certificate path', () => {
    expect(reported(ADYEN_KEY, 'test-CA/ca-cert.pem')).not.toContain('arniko.secret.adyen-api-key');
  });

  it('still reports a database URI password in application source', () => {
    expect(reported('DATABASE_URL=postgres://app:s3cr3tP4ss@db.internal/app\n', 'src/db.ts')).toContain('arniko.secret.database-uri-password');
  });

  it('suppresses a database URI password in a test path', () => {
    expect(reported('DATABASE_URL=postgres://app:s3cr3tP4ss@db.internal/app\n', 'test/resque-web_runner_test.rb')).not.toContain('arniko.secret.database-uri-password');
  });
});
