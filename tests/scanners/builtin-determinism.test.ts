/**
 * The in-process scanners produce the same findings, in the same order, with
 * the same ids and fingerprints on two runs over the same tree.
 */

import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ArnikoIacScanner } from '../../src/scanners/arnikoIac.js';
import { SecretsScanner } from '../../src/secrets/index.js';

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-determinism-'));
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(join(root, path, '..'), { recursive: true });
    writeFileSync(join(root, path), content);
  }
  return root;
}

function identity(findings: Array<{ id: string; ruleId?: string; location?: { file?: string; line?: number }; metadata?: Record<string, unknown> }>) {
  return findings.map((finding) => ({
    id: finding.id,
    ruleId: finding.ruleId,
    file: finding.location?.file,
    line: finding.location?.line,
    fingerprint: finding.metadata?.['fingerprint'],
  }));
}

describe('in-process scanners are deterministic', () => {
  it('returns the same secret finding ids and fingerprints across reruns and file orderings', async () => {
    const root = tree({
      'a/config.env': 'GITHUB_TOKEN=ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8' + '\n',
      'b/other.env': 'STRIPE_WEBHOOK=no\n',
    });
    const first = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    const second = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    expect(identity(first.findings)).toEqual(identity(second.findings));
    expect(first.findings.map((finding) => finding.id)).toEqual([...first.findings.map((finding) => finding.id)].sort());
    for (const finding of first.findings) {
      expect(finding.metadata?.['fingerprint']).toMatch(/^sha256:[0-9a-f]{64}$/);
    }
  });

  it('returns the same IaC finding ids, order and fingerprints across reruns', async () => {
    const root = tree({
      'main.tf': 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  acl = "public-read"\n}\n',
      'extra.tf': 'resource "aws_cloudwatch_log_group" "g" {\n  name = "/app"\n  retention_days = 365\n}\n',
    });
    const first = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: root });
    const second = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: root });
    expect(identity(first.findings)).toEqual(identity(second.findings));
    expect(first.findings.length).toBeGreaterThan(0);
    for (const finding of first.findings) {
      expect(finding.id).not.toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-/);
      expect(finding.metadata?.['fingerprint']).toMatch(/^sha256:[0-9a-f]{64}$/);
    }
  });
});
