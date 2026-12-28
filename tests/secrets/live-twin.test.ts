/**
 * Live-twin tests for the 2.4.0 precision filters.
 *
 * Every suppression added after the 32- and 101-repository studies is pinned
 * beside a live-looking twin in application source that must still report, so
 * a filter cannot quietly turn into a blind spot. The values here are
 * synthetic and shaped like the providers they name; none is a real credential.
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

function suppressed(text: string, file: string): string[] {
  return detectText(text, file, pack)
    .filter((entry) => entry.suppressed !== null)
    .map((entry) => entry.suppressed!.id);
}

const AWS_PAIR = 'AWS_ACCESS_KEY_ID=AKIAZ3M4QW7YHN2K5P6R\nAWS_SECRET_ACCESS_KEY=vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK\n';
const AWS_EXAMPLE = 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n';
const GCP_KEY = "const k = 'AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q';\n";
const BEDROCK_KEY = 'AWS_BEDROCK_API_KEY=ABSK' + 'Q7mZ1pX5tR9wY2nC6vJ4hL8sT2bD0fG3kM6qW9eR1uI5oP8aS3dF7gH2jK4lN6cV0xZ'.repeat(3).slice(0, 112) + '\n';
const GITHUB_TOKEN = 'GITHUB_TOKEN=ghp_K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU\n';
const SOURCEGRAPH_TOKEN = 'SRC_TOKEN=sgp_' + '0123456789abcdef0123456789abcdef01234567\n';
const AGE_KEY = 'AGE_SECRET_KEY=AGE-SECRET-KEY-1' + 'Q7Z3Y8W9X2R5T6V4S0N0J3H8C6M5U2A9L7K4P0D3F6G8H2J5Q7Z3Y8W9X2R5T6V4S0N0J3H8C6M5U2A9L7K4P0D3F6G8H2J5'.slice(0, 58) + '\n';
const SLACK_TOKEN = 'SLACK_TOKEN=xoxb-' + '123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx\n';
const JWT = "const t = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';\n";
const PRIVATE_KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7' + 'A'.repeat(20) + '\n-----END PRIVATE KEY-----\n';
const DB_URI = 'DATABASE_URL=postgres://app:s3cr3tP4ss@db.internal/app\n';
const BASIC_AUTH = 'DATABASE_URL=https://svc:s3cr3tP4ss@db.internal/app\n';
const GENERIC = 'API_KEY=k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i\n';

describe('cloud keys', () => {
  it('reports an AWS pair in application source and suppresses test, example and demo paths', () => {
    expect(reported(AWS_PAIR, 'src/aws.env')).toContain('arniko.secret.aws-access-key-id');
    for (const file of ['tests/aws.env', '.env.example', 'demo/app.py', 'docs/aws.md']) {
      expect(reported(AWS_PAIR, file), file).not.toContain('arniko.secret.aws-access-key-id');
    }
  });

  it('suppresses a template variable and the documented AWS example pair', () => {
    expect(reported('AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}\nAWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}\n', 'src/aws.env')).toEqual([]);
    expect(reported(AWS_EXAMPLE, 'src/aws.env')).toEqual([]);
    expect(suppressed(AWS_EXAMPLE, 'src/aws.env')).toContain('aws-documented-example-key');
  });

  it('reports a GCP API key in application source and suppresses documentation', () => {
    expect(reported(GCP_KEY, 'src/gcp.ts')).toContain('arniko.secret.gcp-api-key');
    expect(reported(GCP_KEY, 'docs/setup.md')).not.toContain('arniko.secret.gcp-api-key');
  });

  it('reports a Bedrock API key in application source and suppresses examples', () => {
    expect(reported(BEDROCK_KEY, 'src/bedrock.ts')).toContain('arniko.secret.aws-bedrock-api-key');
    expect(reported(BEDROCK_KEY, 'examples/bedrock.ts')).not.toContain('arniko.secret.aws-bedrock-api-key');
  });
});

describe('tokens', () => {
  it('reports provider tokens in application source and suppresses test, fixture and doc paths', () => {
    const cases: Array<[string, string, string, string]> = [
      [GITHUB_TOKEN, 'arniko.secret.github-token', 'src/ci.ts', 'tests/ci.ts'],
      [SOURCEGRAPH_TOKEN, 'arniko.secret.sourcegraph-access-token', 'src/sg.ts', 'testdata/sg.ts'],
      [AGE_KEY, 'arniko.secret.age-secret-key', 'src/age.ts', 'docs/age.md'],
      [SLACK_TOKEN, 'arniko.secret.slack-token', 'src/slack.ts', 'docs/slack.md'],
      [JWT, 'arniko.secret.jwt', 'src/token.ts', 'tests/token.ts'],
    ];
    for (const [text, rule, live, quiet] of cases) {
      expect(reported(text, live), rule).toContain(rule);
      expect(reported(text, quiet), rule).not.toContain(rule);
    }
  });
});

describe('private keys', () => {
  it('reports a PEM body in application source and suppresses a test path', () => {
    expect(reported(PRIVATE_KEY, 'src/signing.pem')).toContain('arniko.secret.private-key-block');
    expect(reported(PRIVATE_KEY, 'tests/key.pem')).not.toContain('arniko.secret.private-key-block');
  });

  it('does not report a header mentioned in a regex, a string concatenation or a comment', () => {
    expect(reported('const re = "-----BEGIN PRIVATE KEY-----\\n" + key;\n', 'src/regex.ts')).toEqual([]);
    expect(reported('// example: "-----BEGIN PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA..."\n', 'src/regex.ts')).toEqual([]);
  });
});

describe('connection strings and URLs', () => {
  it('reports a database URI password in application source and suppresses test paths, placeholders, loopback hosts and template variables', () => {
    expect(reported(DB_URI, 'src/db.ts')).toContain('arniko.secret.database-uri-password');
    expect(reported(DB_URI, 'tests/db.ts')).not.toContain('arniko.secret.database-uri-password');
    expect(reported('DATABASE_URL=postgres://lexora:<url-encoded-password>@postgres:5432/db\n', 'src/db.ts')).not.toContain('arniko.secret.database-uri-password');
    expect(reported('DATABASE_URL=postgres://app:s3cr3tP4ss@localhost:5432/db\n', 'src/db.ts')).not.toContain('arniko.secret.database-uri-password');
    expect(reported('DATABASE_URL=postgres://${DB_USER}:${DB_PASSWORD}@db.internal:5432/app\n', 'src/db.ts')).not.toContain('arniko.secret.database-uri-password');
  });

  it('reports a basic-auth URL password in application source and suppresses placeholders and masked values', () => {
    expect(reported(BASIC_AUTH, 'src/url.ts')).toContain('arniko.secret.basic-auth-url-password');
    expect(reported('DATABASE_URL=https://user:pass@example.com/app\n', 'src/url.ts')).not.toContain('arniko.secret.basic-auth-url-password');
    expect(reported('https://user:***@github.com/repo\n', 'src/url.ts')).not.toContain('arniko.secret.basic-auth-url-password');
    expect(reported('https://user:pass-word-12@gw.example-1\n', 'src/url.ts')).not.toContain('arniko.secret.basic-auth-url-password');
  });
});

describe('generic credential assignments', () => {
  it('reports a high-entropy assignment in application source', () => {
    expect(reported(GENERIC, 'src/config.ts')).toContain('arniko.secret.generic-api-key');
    expect(reported("clientSecret: 'k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i'\n", 'src/config.ts')).toContain('arniko.secret.generic-api-key');
    expect(reported('{"apiKey":"k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i"}\n', 'console/backend/legacy_sql/V1.16__insert_workflow_data.sql')).toContain('arniko.secret.generic-api-key');
  });

  it('suppresses template variables, placeholders, low-entropy values and test paths', () => {
    for (const text of [
      'API_KEY=${API_KEY}\n',
      'API_KEY=your-api-key-here\n',
      'API_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n',
    ]) {
      expect(reported(text, 'src/config.ts'), text.trim()).not.toContain('arniko.secret.generic-api-key');
    }
    expect(reported(GENERIC, 'tests/config.test.ts')).not.toContain('arniko.secret.generic-api-key');
  });

  it('loses to a provider rule when both explain the same value', () => {
    expect(reported(GITHUB_TOKEN, 'src/ci.ts')).toEqual(['arniko.secret.github-token']);
  });
});

describe('code expressions and template defaults', () => {
  it('suppresses code expressions, identifiers and template defaults while keeping live-looking twins', () => {
    const quiet: Array<[string, string]> = [
      ['const token = ++state.nextTokenVersion;\n', 'src/a.ts'],
      ['MANAGED_CREDENTIAL = "astron-bootstrap-managed-v1"\n', 'src/a.py'],
      ['OPENSEARCH_PASSWORD=infini_rag_flow_OS_01\n', 'docker/.env'],
      ["Object.freeze({ token: 'deepseek-r1-distill-qwen', families: [] })\n", 'src/family.ts'],
      ['secretAccessKey: env.S3_SECRET_KEY,\n', 'src/s3.ts'],
      ['lease_token=workspace_items.lease_token+1,lease_owner=NULL\n', 'core/restore.py'],
      ['1password=AgileBits.1Password dropbox=Dropbox.Dropbox\n', 'src/programs.py'],
      ["const token = 'cursorAuth/accessToken';\n", 'src/cursor.js'],
      ["const token = '/api_key=/password=';\n", 'src/redact.ts'],
      ['POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-localdevpassword0123456789abcdef}\n', 'compose.dev.yml'],
      ['token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.."\n', 'src/token.ts'],
      ["mixpanelToken: '9c0f1e2d3c4b5a69788796a5b4c3d2e0'\n", 'assets/a.js'],
      ["datadogRumClientToken: 'pub0f1e2d3c4b5a69788796a5b4c3d2e0f1'\n", 'assets/a.js'],
      ["const u = 'wss://x?trustedclienttoken=6A5AA1D4EAFF4E9FB37E23D68491D6F4';\n", 'src/tts.ts'],
      ['const TRUSTED_TOKEN = "6A5AA1D4EAFF4E9FB37E23D68491D6F4";\n', 'src/agents/tools/edge-tts.ts'],
      ['SEC_WEBHOOK="arn:aws:secretsmanager:us-east-1:123456789012:secret:grafana/webhook-secret"\n', 'deploy/apprunner.sh'],
      ['SYNAPSE_DB_URL=postgresql+asyncpg://${POSTGRES_USER:-synapse}:${POSTGRES_PASSWORD:-synapse}@synapse-postgres:5432/${POSTGRES_DB:-synapse}\n', 'docker-compose.yml'],
    ];
    for (const [text, file] of quiet) {
      expect(reported(text, file), text.trim()).toEqual([]);
    }
    const live: Array<[string, string]> = [
      ['BIOPORTAL_API_KEY = "8b5b78c0-1234-4abc-9def-0123456789ab"\n', 'src/tool.py'],
      ['API_SECRET = "Xqiy0AtbQt-Xbx4bdoc8Kw"\n', 'src/ui.html'],
      ['POSTGRES_PASSWORD=k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i\n', 'src/db.ts'],
      ['const TRUSTED_TOKEN = "6a5a1b2c3d4e5f6a7b8c9d0e1f2a3b4f";\n', 'src/agents/tools/edge-tts.ts'],
    ];
    for (const [text, file] of live) {
      expect(reported(text, file), text.trim()).toContain('arniko.secret.generic-api-key');
    }
  });

  it('suppresses the AWS SigV4 test-suite vectors and the plus variant of the documented example secret', () => {
    expect(reported('secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),\n', 'src/bedrock.rs')).toEqual([]);
    expect(reported('authorization: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",\n', 'src/sigv4.rs')).toEqual([]);
    expect(reported('let token = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";\n', 'src/sigv4.rs')).toEqual([]);
    expect(suppressed('let token = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";\n', 'src/sigv4.rs')).toContain('aws-sigv4-test-suite-token');
  });
});

describe('the pack-wide path allowlist', () => {
  it('suppresses live-looking values in test, fixture, example, demo, cookbook and documentation paths', () => {
    const quiet = [
      'tests/config.env',
      'testdata/config.env',
      'fixtures/config.env',
      'examples/app.ts',
      'demo/app.py',
      'cookbook/notebook.ipynb',
      'docs/setup.md',
      'CHANGELOG.md',
      '.env.example',
      'src/config.test.ts',
      'src/config.spec.js',
    ];
    for (const file of quiet) {
      for (const text of [AWS_PAIR, GITHUB_TOKEN, DB_URI, BASIC_AUTH, GENERIC, PRIVATE_KEY]) {
        expect(reported(text, file), `${file}: ${text.split('\n')[0]}`).toEqual([]);
      }
    }
  });

  it('still reports the same values in application source', () => {
    for (const text of [AWS_PAIR, GITHUB_TOKEN, DB_URI, BASIC_AUTH, GENERIC, PRIVATE_KEY]) {
      expect(reported(text, 'src/config.ts').length, text.split('\n')[0]).toBeGreaterThan(0);
    }
  });
});
