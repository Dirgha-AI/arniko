/**
 * Live-twin tests for the 2.4.0 precision filters.
 *
 * Every suppression added after the 32- and 101-repository studies is pinned
 * beside a live-looking twin in application source that must still report, so
 * a filter cannot quietly turn into a blind spot. Each quiet case names the
 * suppression it expects, and the mixed-line cases prove a benign construct
 * does not silence a different credential on the same line. The values here
 * are synthetic and shaped like the providers they name; none is a real
 * credential.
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

function expectQuiet(text: string, file: string, suppression: string): void {
  expect(reported(text, file), text.trim()).toEqual([]);
  expect(suppressed(text, file), text.trim()).toContain(suppression);
}

const AWS_PAIR = 'AWS_ACCESS_KEY_ID=AKIAZ3M4QW7YHN2K5P6R\nAWS_SECRET_ACCESS_KEY=vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK\n';
const AWS_EXAMPLE = 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n';
const GCP_KEY = "const k = 'AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q';\n";
const BEDROCK_KEY = 'AWS_BEDROCK_API_KEY=ABSK' + 'Q7mZ1pX5tR9wY2nC6vJ4hL8sT2bD0fG3kM6qW9eR1uI5oP8aS3dF7gH2jK4lN6cV0xZ'.repeat(4).slice(0, 128) + '\n';
const GITHUB_TOKEN = 'GITHUB_TOKEN=ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU\n';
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
      expect(suppressed(AWS_PAIR, file), file).toContain('test-fixture-example-doc-path');
    }
  });

  it('suppresses a template variable and the documented AWS example pair', () => {
    expect(reported('AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}\nAWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}\n', 'src/aws.env')).toEqual([]);
    expectQuiet(AWS_EXAMPLE, 'src/aws.env', 'aws-documented-example-key');
  });

  it('reports a GCP API key in application source and suppresses documentation', () => {
    expect(reported(GCP_KEY, 'src/gcp.ts')).toContain('arniko.secret.gcp-api-key');
    expect(reported(GCP_KEY, 'docs/setup.md')).not.toContain('arniko.secret.gcp-api-key');
    expect(suppressed(GCP_KEY, 'docs/setup.md')).toContain('test-fixture-example-doc-path');
  });

  it('reports a 132-character Bedrock API key in application source and suppresses examples', () => {
    expect(reported(BEDROCK_KEY, 'src/bedrock.ts')).toContain('arniko.secret.aws-bedrock-api-key');
    expect(reported(BEDROCK_KEY, 'examples/bedrock.ts')).not.toContain('arniko.secret.aws-bedrock-api-key');
    expect(suppressed(BEDROCK_KEY, 'examples/bedrock.ts')).toContain('test-fixture-example-doc-path');
  });

  it('reports a Bedrock key before comma, brace, bracket and parenthesis delimiters', () => {
    const key = 'ABSK' + 'Q7mZ1pX5tR9wY2nC6vJ4hL8sT2bD0fG3kM6qW9eR1uI5oP8aS3dF7gH2jK4lN6cV0xZ'.repeat(4).slice(0, 128);
    for (const text of [`const k = [${key}, 1];\n`, `const k = { key: '${key}' };\n`, `const k = (${key});\n`, `const k = [${key}];\n`]) {
      expect(reported(text, 'src/bedrock.ts'), text.slice(0, 24)).toContain('arniko.secret.aws-bedrock-api-key');
    }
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
      expect(suppressed(text, quiet), rule).toContain('test-fixture-example-doc-path');
    }
  });
});

describe('private keys', () => {
  it('reports a PEM body in application source and suppresses a test path', () => {
    expect(reported(PRIVATE_KEY, 'src/signing.pem')).toContain('arniko.secret.private-key-block');
    expect(reported(PRIVATE_KEY, 'tests/key.pem')).not.toContain('arniko.secret.private-key-block');
    expect(suppressed(PRIVATE_KEY, 'tests/key.pem')).toContain('test-fixture-example-doc-path');
  });

  it('reports an indented PEM body in a YAML block', () => {
    const indented = 'key: |\n  -----BEGIN PRIVATE KEY-----\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7AAAAAAAAAAAAAAAAAAAA\n  -----END PRIVATE KEY-----\n';
    expect(reported(indented, 'src/config.yaml')).toContain('arniko.secret.private-key-block');
  });

  it('does not report a header mentioned in a regex, a string concatenation, a comment or a same-line string', () => {
    expect(reported('const re = "-----BEGIN PRIVATE KEY-----\\n" + key;\n', 'src/regex.ts')).toEqual([]);
    expect(reported('// example: "-----BEGIN PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA..."\n', 'src/regex.ts')).toEqual([]);
    expect(reported('const k = "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7AAAAAAAAAAAAAAAAAAAA";\n', 'src/regex.ts')).toEqual([]);
  });
});

describe('connection strings and URLs', () => {
  it('reports a database URI password in application source and suppresses test paths, placeholders, loopback hosts and template variables', () => {
    expect(reported(DB_URI, 'src/db.ts')).toContain('arniko.secret.database-uri-password');
    expect(reported(DB_URI, 'tests/db.ts')).not.toContain('arniko.secret.database-uri-password');
    expect(suppressed(DB_URI, 'tests/db.ts')).toContain('test-fixture-example-doc-path');
    expectQuiet('DATABASE_URL=postgres://lexora:<url-encoded-password>@postgres:5432/db\n', 'src/db.ts', 'environment-interpolation');
    expectQuiet('DATABASE_URL=postgres://app:s3cr3tP4ss@localhost:5432/db\n', 'src/db.ts', 'database-uri-example-host');
    expectQuiet('DATABASE_URL=postgres://${DB_USER}:${DB_PASSWORD}@db.internal:5432/app\n', 'src/db.ts', 'database-uri-template-variable');
  });

  it('reports a literal password beside a template-variable user and a live URI beside an example URI on the same line', () => {
    expect(reported('DATABASE_URL=postgres://${DB_USER}:k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i@db.internal:5432/app\n', 'src/db.ts')).toContain('arniko.secret.database-uri-password');
    expect(reported('DATABASE_URL=postgres://app:s3cr3tP4ss@example.com/app postgres://app:s3cr3tP4ss@db.internal/app\n', 'src/db.ts')).toContain('arniko.secret.database-uri-password');
    expect(reported('jdbc:mysql://example.com:3306/db?password=s3cr3tP4ss jdbc:mysql://db.internal:3306/db?password=s3cr3tP4ss\n', 'src/db.ts')).toContain('arniko.secret.jdbc-password');
  });

  it('reports a basic-auth URL password in application source and suppresses placeholders and masked values', () => {
    expect(reported(BASIC_AUTH, 'src/url.ts')).toContain('arniko.secret.basic-auth-url-password');
    expectQuiet('DATABASE_URL=https://user:password123@db.internal/app\n', 'src/url.ts', 'basic-auth-placeholder-password');
    expect(reported('https://user:***@db.internal/repo\n', 'src/url.ts')).toEqual([]);
    expectQuiet('https://user:s3cr3tP4ss@example.com/app\n', 'src/url.ts', 'basic-auth-example-host');
    expect(reported('https://user:s3cr3tP4ss@db.internal/app\n', 'src/url.ts')).toContain('arniko.secret.basic-auth-url-password');
  });
});

describe('generic credential assignments', () => {
  it('reports a high-entropy assignment in application source', () => {
    expect(reported(GENERIC, 'src/config.ts')).toContain('arniko.secret.generic-api-key');
    expect(reported("clientSecret: 'k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i'\n", 'src/config.ts')).toContain('arniko.secret.generic-api-key');
    expect(reported('{"apiKey":"k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i"}\n', 'console/backend/legacy_sql/V1.16__insert_workflow_data.sql')).toContain('arniko.secret.generic-api-key');
  });

  it('reports high-entropy values with hyphens, underscores, dots or an equals sign in the middle', () => {
    for (const value of [
      'k9Q2mX7pLr4-TsW8yBn6HcD3f-Ga1ZeU0i',
      'k9Q2mX7pLr4_TsW8yBn6HcD3f_Ga1ZeU0i',
      'AbCdEfGh.IjKlMnOp.QrStUvWx',
      'k9Q2mX7pLr4TsW8y=Bn6HcD3fGa1ZeU0i',
    ]) {
      expect(reported(`API_KEY="${value}"\n`, 'src/config.ts'), value).toContain('arniko.secret.generic-api-key');
    }
  });

  it('suppresses template variables, placeholders, low-entropy values and test paths', () => {
    expect(reported('API_KEY=${API_KEY}\n', 'src/config.ts')).toEqual([]);
    expectQuiet('API_KEY=changeme_1234567\n', 'src/config.ts', 'placeholder-value');
    expectQuiet('API_KEY=process.env.API_KEY\n', 'src/config.ts', 'environment-interpolation');
    expectQuiet('API_KEY=config/production/secrets.yaml\n', 'src/config.ts', 'file-path-value');
    expect(reported('API_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n', 'src/config.ts')).not.toContain('arniko.secret.generic-api-key');
    expect(reported(GENERIC, 'tests/config.test.ts')).not.toContain('arniko.secret.generic-api-key');
    expect(suppressed(GENERIC, 'tests/config.test.ts')).toContain('test-fixture-example-doc-path');
  });

  it('loses to a provider rule when both explain the same value', () => {
    expect(reported(GITHUB_TOKEN, 'src/ci.ts')).toEqual(['arniko.secret.github-token']);
  });
});

describe('code expressions and template defaults', () => {
  it('suppresses code expressions, identifiers and template defaults while keeping live-looking twins', () => {
    const quiet: Array<[string, string, string]> = [
      ['const token = ++state.nextTokenVersion;\n', 'src/a.ts', 'generic-code-expression'],
      ['MANAGED_CREDENTIAL = "astron-bootstrap-managed-v1"\n', 'src/a.py', 'generic-code-expression'],
      ['OPENSEARCH_PASSWORD=infini_rag_flow_OS_01\n', 'docker/.env', 'generic-code-expression'],
      ["Object.freeze({ token: 'deepseek-r1-distill-qwen', families: [] })\n", 'src/family.ts', 'generic-code-expression'],
      ['secretAccessKey: env.S3_SECRET_KEY,\n', 'src/s3.ts', 'generic-code-expression'],
      ['lease_token=workspace_items.lease_token+1,lease_owner=NULL\n', 'core/restore.py', 'generic-code-expression'],
      ['1password=AgileBits.1Password dropbox=Dropbox.Dropbox\n', 'src/programs.py', 'generic-code-expression'],
      ["const token = 'cursorAuth/accessToken';\n", 'src/cursor.js', 'generic-code-expression'],
      ["const token = '/api_key=/password=';\n", 'src/redact.ts', 'generic-code-expression'],
      ['clientToken: cfg.datadogRumClientToken,\n', 'assets/js/a.js', 'generic-code-expression'],
      ['apiKey: ctx.tavilyAPIKey,\n', 'src/a.swift', 'generic-code-expression'],
      ['expectedToken: deps.missionControlBearerToken ?? null,\n', 'src/a.ts', 'generic-code-expression'],
      ['authToken: selectedIDE.authToken,\n', 'src/a.tsx', 'generic-code-expression'],
      ['apiKey: state.selectedApiKeyOption,\n', 'src/a.tsx', 'generic-code-expression'],
      ['onChangeAPIKey: context.onChangeAPIKey,\n', 'src/a.tsx', 'generic-code-expression'],
      ['const currentOpenAIApiKey = openAIMetadata.apiKey\n', 'src/a.tsx', 'generic-code-expression'],
      ['const token = latestSearchTokenRef.current;\n', 'src/a.tsx', 'generic-code-expression'],
      ['const awsSecretAccessKey = providerOptions.awsSecretAccessKey || "";\n', 'src/a.ts', 'generic-code-expression'],
      ['var token = window.__WB_TOKEN__ || "";\n', 'src/a.ts', 'generic-code-expression'],
      ['validityWindowEvidenceToken: discriminant.validityWindowEvidenceToken,\n', 'src/a.ts', 'generic-code-expression'],
      ['registrationInviteGrantToken: payload.registrationInviteGrantToken,\n', 'src/a.ts', 'generic-code-expression'],
      ['grantToken: options.registrationInviteGrantToken,\n', 'src/a.ts', 'generic-code-expression'],
      ['systemAdminMustChangePassword: record.systemAdminMustChangePassword,\n', 'src/a.ts', 'generic-code-expression'],
      ['isSavingApiKey: credentials.isSavingApiKey,\n', 'src/a.ts', 'generic-code-expression'],
      ['isLoadingApiKey: credentials.isLoadingApiKey,\n', 'src/a.ts', 'generic-code-expression'],
      ['const registrationInviteGrantToken = passwordRegistrationInviteCodeRequired.value\n', 'src/a.ts', 'generic-code-expression'],
      ['POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-localdevpassword0123456789abcdef}\n', 'compose.dev.yml', 'generic-template-default'],
      ['token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.."\n', 'src/token.ts', 'generic-truncated-example'],
      ["mixpanelToken: '9c0f1e2d3c4b5a69788796a5b4c3d2e0'\n", 'assets/a.js', 'generic-client-side-token'],
      ["datadogRumClientToken: 'pub0f1e2d3c4b5a69788796a5b4c3d2e0f1'\n", 'assets/a.js', 'generic-client-side-token'],
      ['const TRUSTED_TOKEN = "6A5AA1D4EAFF4E9FB37E23D68491D6F4";\n', 'src/agents/tools/edge-tts.ts', 'edge-tts-trusted-client-token'],
      ['SYNAPSE_DB_URL=postgresql://${POSTGRES_USER:-synapse}:${POSTGRES_PASSWORD:-synapse}@synapse-postgres:5432/${POSTGRES_DB:-synapse}\n', 'docker-compose.yml', 'database-uri-template-variable'],
      ['clientSecret: args.auth.clientSecret,\n', 'src/a.ts', 'generic-code-expression'],
      ['apiKey: this._apiKeyValue,\n', 'src/a.ts', 'generic-code-expression'],
      ['continuationToken = response.NextContinuationToken\n', 'src/a.ts', 'generic-code-expression'],
      ['continuationToken = response.IsTruncated ? response.NextContinuationToken : undefined\n', 'src/a.ts', 'generic-code-expression'],
      ['apiKey = JeevigApp.apiKeyValue\n', 'src/a.ts', 'letters-only-placeholder'],
      ['next_page_token: ClinicalTrials.gov returns this\n', 'src/a.json', 'letters-only-placeholder'],
      ['client_secret: PROVIDERS.iflow.clientSecret\n', 'src/a.js', 'letters-only-placeholder'],
      ['ClientSecret: TRAE_CONFIG.clientSecret,\n', 'src/a.js', 'letters-only-placeholder'],
      ['authToken: _project.authenticator,\n', 'src/a.tsx', 'letters-only-placeholder'],
      ['secret: CST.BlobStoreThing\n', 'src/a.ts', 'letters-only-placeholder'],
      ["$password = ConvertTo-SecureString ('Lx9!' + [Guid]::NewGuid()) -AsPlainText\n", 'src/a.ps1', 'letters-only-placeholder'],
      ['api_key: str = Config.AUTH_QUERY_PARAM_DEFAULT\n', 'src/a.py', 'letters-only-placeholder'],
      ['password=Env.PG_BE_PASSWORD\n', 'src/a.py', 'letters-only-placeholder'],
      ['apiKey: BYO_KEYS.vercelKey,\n', 'src/a.ts', 'letters-only-placeholder'],
      ['apiKey: BYO_KEYS.emerging,\n', 'src/a.ts', 'letters-only-placeholder'],
    ];
    for (const [text, file, suppression] of quiet) {
      expectQuiet(text, file, suppression);
    }
    expect(reported('SEC_WEBHOOK="arn:aws:secretsmanager:us-east-1:123456789012:secret:grafana/webhook-secret"\n', 'deploy/apprunner.sh')).toEqual([]);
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

  it('keeps a live assignment on a line that also holds a benign construct', () => {
    for (const text of [
      'OTHER=${OTHER:-localdevpassword0123456789abcdef}, API_KEY=k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i\n',
      'mixpanelToken="9c0f1e2d3c4b5a69788796a5b4c3d2e0", API_KEY="k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i"\n',
      'SECRET_ARN="arn:aws:secretsmanager:us-east-1:123456789012:secret:grafana/webhook-secret", API_KEY=k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i\n',
      'withXSRFToken: defaultToConfig2, API_KEY: k9Q2mX7pLr4TsW8yBn6HcD3fGa1ZeU0i,\n',
    ]) {
      expect(reported(text, 'src/mixed.ts'), text.trim()).toContain('arniko.secret.generic-api-key');
    }
  });

  it('suppresses the AWS SigV4 test-suite vectors and the plus variant of the documented example secret', () => {
    expectQuiet('secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),\n', 'src/bedrock.rs', 'aws-documented-example-key');
    expectQuiet('authorization: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",\n', 'src/sigv4.rs', 'aws-sigv4-test-suite-credential');
    expectQuiet('let token = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";\n', 'src/sigv4.rs', 'aws-sigv4-test-suite-token');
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
      'llms.txt',
      'llms-full.txt',
      'packages/tui/spike/real-graph.json',
    ];
    for (const file of quiet) {
      for (const text of [AWS_PAIR, GITHUB_TOKEN, DB_URI, BASIC_AUTH, GENERIC, PRIVATE_KEY]) {
        expect(reported(text, file), `${file}: ${text.split('\n')[0]}`).toEqual([]);
        expect(suppressed(text, file), `${file}: ${text.split('\n')[0]}`).toContain('test-fixture-example-doc-path');
      }
    }
  });

  it('still reports the same values in application source', () => {
    for (const text of [AWS_PAIR, GITHUB_TOKEN, DB_URI, BASIC_AUTH, GENERIC, PRIVATE_KEY]) {
      expect(reported(text, 'src/config.ts').length, text.split('\n')[0]).toBeGreaterThan(0);
    }
  });
});
