/**
 * Fingerprint-based secret baselines.
 *
 * The defect these tests name is the one a location-only baseline creates: a
 * different credential written at the same file and line as an accepted one
 * would be silently suppressed. Matching is on a hash of the credential, so
 * known values are suppressed, a new value is reported, a rotated value is
 * reported, and an entry that no longer matches anything is surfaced as stale.
 * The raw credential must never appear in the baseline file or a finding.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  applySecretBaseline,
  fingerprintFromSecretHash,
  parseSecretBaseline,
  SECRETS_BASELINE_SCHEMA,
  secretFingerprint,
  secretHash,
  serializeSecretBaseline,
  writeSecretBaseline,
} from '../../src/secrets/baseline.js';
import { SecretsScanner } from '../../src/secrets/index.js';

const SECRET_A = 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU';
const SECRET_B = 'ghp_' + 'Z9x8cV7bN6mM5lK4jH3gF2dS1aQ0wE9rT8yU';

function directory(): string {
  return mkdtempSync(join(tmpdir(), 'arniko-secrets-baseline-'));
}

describe('a fingerprint identifies a secret without storing it', () => {
  it('changes when the rule, path or secret changes, and never contains the secret', () => {
    const base = secretFingerprint('rule.a', 'src/app.env', SECRET_A);
    expect(base).toMatch(/^[0-9a-f]{64}$/);
    expect(base).not.toContain(SECRET_A);
    expect(secretFingerprint('rule.a', 'src/app.env', SECRET_B)).not.toBe(base);
    expect(secretFingerprint('rule.b', 'src/app.env', SECRET_A)).not.toBe(base);
    expect(secretFingerprint('rule.a', 'src/other.env', SECRET_A)).not.toBe(base);
    expect(secretFingerprint('rule.a', './src/app.env', SECRET_A)).toBe(base);
    expect(fingerprintFromSecretHash('rule.a', 'src/app.env', secretHash(SECRET_A))).toBe(base);
  });
});

describe('a baseline suppresses known secrets only', () => {
  it('writes a masked, fingerprint-only baseline and suppresses the same secret on the next run', async () => {
    const root = directory();
    const baselinePath = join(root, 'secrets-baseline.json');
    writeFileSync(join(root, 'app.env'), `GITHUB_TOKEN=${SECRET_A}\n`);

    const first = await new SecretsScanner({ baselineWritePath: baselinePath }).run({
      type: 'codebase',
      identifier: root,
    });
    expect(first.status).toBe('completed');
    expect(first.findings).toHaveLength(1);

    const baselineText = readFileSync(baselinePath, 'utf8');
    expect(baselineText).not.toContain(SECRET_A);
    const baseline = parseSecretBaseline(baselineText, baselinePath);
    expect(baseline.schema).toBe(SECRETS_BASELINE_SCHEMA);
    expect(baseline.entries).toHaveLength(1);
    expect(baseline.entries[0]).toMatchObject({
      ruleId: 'arniko.secret.github-token',
      file: 'app.env',
      line: 1,
    });
    expect(baseline.entries[0]?.secretPreview).toBe('gh************eU');
    expect(baseline.entries[0]?.fingerprint).toMatch(/^[0-9a-f]{64}$/);

    const second = await new SecretsScanner({ baselinePath }).run({ type: 'codebase', identifier: root });
    expect(second.status).toBe('completed');
    expect(second.findings).toHaveLength(0);
    expect(second.metadata?.['baseline']).toMatchObject({
      path: baselinePath,
      suppressed: 1,
      new: 0,
      stale: [],
      refused: [],
    });
  });

  it('never suppresses a changed secret at the same path and line', async () => {
    const root = directory();
    const baselinePath = join(root, 'secrets-baseline.json');
    const file = join(root, 'app.env');
    writeFileSync(file, `GITHUB_TOKEN=${SECRET_A}\n`);
    await new SecretsScanner({ baselineWritePath: baselinePath }).run({ type: 'codebase', identifier: root });

    // Same file, same rule, same line, different credential.
    writeFileSync(file, `GITHUB_TOKEN=${SECRET_B}\n`);
    const result = await new SecretsScanner({ baselinePath }).run({ type: 'codebase', identifier: root });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.evidence).not.toContain(SECRET_B);
    expect(result.findings[0]?.metadata?.['secretHash']).toBe(secretHash(SECRET_B));
    expect(result.metadata?.['baseline']).toMatchObject({ suppressed: 0, new: 1 });
    const baselineMeta = result.metadata?.['baseline'] as { stale: Array<{ fingerprint: string }> };
    expect(baselineMeta.stale).toHaveLength(1);
    expect(baselineMeta.stale[0]?.fingerprint).toBe(secretFingerprint('arniko.secret.github-token', 'app.env', SECRET_A));
  });

  it('never suppresses a new secret in another file, and still suppresses the known one', async () => {
    const root = directory();
    const baselinePath = join(root, 'secrets-baseline.json');
    writeFileSync(join(root, 'known.env'), `GITHUB_TOKEN=${SECRET_A}\n`);
    await new SecretsScanner({ baselineWritePath: baselinePath }).run({ type: 'codebase', identifier: root });

    writeFileSync(join(root, 'new.env'), `GITHUB_TOKEN=${SECRET_B}\n`);
    const result = await new SecretsScanner({ baselinePath }).run({ type: 'codebase', identifier: root });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.location?.file).toBe('new.env');
    expect(result.metadata?.['baseline']).toMatchObject({ suppressed: 1, new: 1, stale: [] });
  });

  it('keeps suppressing a known secret after it moves to another line', async () => {
    const root = directory();
    const baselinePath = join(root, 'secrets-baseline.json');
    const file = join(root, 'app.env');
    writeFileSync(file, `GITHUB_TOKEN=${SECRET_A}\n`);
    await new SecretsScanner({ baselineWritePath: baselinePath }).run({ type: 'codebase', identifier: root });

    writeFileSync(file, `# moved\n\nGITHUB_TOKEN=${SECRET_A}\n`);
    const result = await new SecretsScanner({ baselinePath }).run({ type: 'codebase', identifier: root });
    expect(result.findings).toHaveLength(0);
    expect(result.metadata?.['baseline']).toMatchObject({ suppressed: 1, new: 0, stale: [] });
  });

  it('surfaces a stale baseline entry when the finding is gone', async () => {
    const root = directory();
    const baselinePath = join(root, 'secrets-baseline.json');
    const file = join(root, 'app.env');
    writeFileSync(file, `GITHUB_TOKEN=${SECRET_A}\n`);
    await new SecretsScanner({ baselineWritePath: baselinePath }).run({ type: 'codebase', identifier: root });

    rmSync(file);
    const result = await new SecretsScanner({ baselinePath }).run({ type: 'codebase', identifier: root });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(0);
    const meta = result.metadata?.['baseline'] as { stale: Array<{ fingerprint: string; ruleId: string; file: string }> };
    expect(meta.stale).toHaveLength(1);
    expect(meta.stale[0]).toMatchObject({
      ruleId: 'arniko.secret.github-token',
      file: 'app.env',
      fingerprint: secretFingerprint('arniko.secret.github-token', 'app.env', SECRET_A),
    });
  });
});

describe('a baseline file is validated and fails the scan when unusable', () => {
  it('refuses a baseline that stores a raw secret', () => {
    const baseline = {
      schema: SECRETS_BASELINE_SCHEMA,
      createdAt: new Date().toISOString(),
      entries: [
        {
          fingerprint: secretFingerprint('rule', 'file', SECRET_A),
          ruleId: 'rule',
          file: 'file',
          line: 1,
          title: 'title',
          secretPreview: 'gh***2eU',
          secret: SECRET_A,
        },
      ],
    };
    expect(() => parseSecretBaseline(JSON.stringify(baseline), 'baseline.json')).toThrow(/raw secret/);
  });

  it('refuses a wrong schema, malformed JSON and a non-fingerprint entry', () => {
    expect(() => parseSecretBaseline('{', 'baseline.json')).toThrow(/not JSON/);
    expect(() => parseSecretBaseline(JSON.stringify({ schema: 'wrong', entries: [] }), 'baseline.json')).toThrow(
      /schema/
    );
    expect(() =>
      parseSecretBaseline(
        JSON.stringify({
          schema: SECRETS_BASELINE_SCHEMA,
          entries: [{ fingerprint: 'abc', ruleId: 'r', file: 'f', title: 't', secretPreview: 'p' }],
        }),
        'baseline.json'
      )
    ).toThrow(/fingerprint/);
  });

  it('fails the scan rather than reporting findings when the baseline cannot be read', async () => {
    const root = directory();
    writeFileSync(join(root, 'app.env'), `GITHUB_TOKEN=${SECRET_A}\n`);
    const broken = join(root, 'broken.json');
    writeFileSync(broken, '{"schema":"wrong","entries":[]}');
    const result = await new SecretsScanner({ baselinePath: broken }).run({ type: 'codebase', identifier: root });
    expect(result.status).toBe('failed');
    expect(result.findings).toEqual([]);
    expect(result.error).toMatch(/secrets baseline could not be loaded/);
  });
});

describe('baseline matching edge cases', () => {
  it('refuses an expired entry and reports the finding as new', async () => {
    const root = directory();
    writeFileSync(join(root, 'app.env'), `GITHUB_TOKEN=${SECRET_A}\n`);
    const scan = await new SecretsScanner().run({ type: 'codebase', identifier: root });
    const written = writeSecretBaseline(scan.findings, {
      reason: 'temporary acceptance',
      expires: new Date(Date.now() - 1000),
    });
    const baseline = parseSecretBaseline(serializeSecretBaseline(written), 'baseline.json');
    const outcome = applySecretBaseline(scan.findings, baseline, 'baseline.json');
    expect(outcome.findings).toHaveLength(1);
    expect(outcome.suppressed).toHaveLength(0);
    expect(outcome.refused).toHaveLength(1);
    expect(outcome.refused[0]?.reason).toMatch(/expired/);
  });
});

describe('a baseline preview never carries the raw credential', () => {
  it('masks an evidence string written verbatim by a caller', () => {
    const finding = {
      id: 'f-1',
      tool: 'custom',
      severity: 'high',
      title: 'GitHub token',
      description: 'token',
      ruleId: 'arniko.secret.github-token',
      location: { file: 'app.env', line: 1 },
      evidence: `GITHUB_TOKEN=${SECRET_A}`,
      metadata: { secretHash: secretHash(SECRET_A) },
    } as never;
    const baseline = writeSecretBaseline([finding]);
    const text = serializeSecretBaseline(baseline);
    expect(text).not.toContain(SECRET_A);
    expect(text).not.toContain('ghp_K3f9');
    expect(baseline.entries[0]?.secretPreview).toBe('GI************eU');
    expect(() => parseSecretBaseline(text)).not.toThrow();
  });

  it('refuses an entry that carries an unknown secret-like key', () => {
    const baseline = {
      schema: SECRETS_BASELINE_SCHEMA,
      entries: [
        {
          fingerprint: secretFingerprint('rule', 'file', SECRET_A),
          ruleId: 'rule',
          file: 'file',
          title: 'title',
          secretPreview: 'gh***2eU',
          secretValue: SECRET_A,
        },
      ],
    };
    expect(() => parseSecretBaseline(JSON.stringify(baseline), 'baseline.json')).toThrow(/unknown field "secretValue"/);
  });

  it('refuses an unmasked secretPreview', () => {
    const baseline = {
      schema: SECRETS_BASELINE_SCHEMA,
      entries: [
        {
          fingerprint: secretFingerprint('rule', 'file', SECRET_A),
          ruleId: 'rule',
          file: 'file',
          title: 'title',
          secretPreview: SECRET_A,
        },
      ],
    };
    expect(() => parseSecretBaseline(JSON.stringify(baseline), 'baseline.json')).toThrow(/masked preview/);
  });
});
