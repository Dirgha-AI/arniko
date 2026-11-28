/**
 * Third-party checks inside a normal scan.
 *
 * The adapter is the seam between `src/extensions` and the scan pipeline, so the
 * assertions here are about wiring: a bundle with no directory is a skip with the
 * path named, a bundle that does not validate fails the row, and a finding that
 * reaches the contract is `present` — a check cannot claim reachability, because
 * it has no proof to offer.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildContractDocument } from '../../src/contract/normalise.js';
import { scanners } from '../../src/scanners/index.js';
import { CHECKS_ENV, ExtensionChecksScanner } from '../../src/scanners/extensionChecks.js';
import type { Finding } from '../../src/orchestrator.js';
import { VULNERABLE_TF, WILDCARD_DOCUMENT } from './fixtures.js';

const temporary: string[] = [];

async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-scan-'));
  temporary.push(directory);
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

const target = (identifier: string) => ({ type: 'codebase' as const, identifier });

describe('the registry', () => {
  it('registers the extension adapter as an in-process first-party scanner', () => {
    const entry = scanners['custom'];
    expect(entry).toBeDefined();
    expect(entry?.adapter).toBe('ExtensionChecksScanner');
    expect(entry?.transport).toBe('in-process');
    expect(entry?.licence.spdx).toBe('Apache-2.0 OR MPL-2.0');
  });
});

describe('ExtensionChecksScanner', () => {
  it('reports a finding from a bundle in the target', async () => {
    const root = await tree({
      'main.tf': VULNERABLE_TF,
      '.arniko/checks/no-wildcard.check.yaml': WILDCARD_DOCUMENT,
    });
    const result = await new ExtensionChecksScanner().run(target(root));

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.ruleId).toBe('acme/no-wildcard-action');
    expect(result.findings[0]?.location).toEqual({ file: 'main.tf', line: 4 });
    expect(result.tool).toBe('custom');
  });

  it('skips with the path it looked in when no bundle exists', async () => {
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const result = await new ExtensionChecksScanner().run(target(root));

    expect(result.status).toBe('skipped');
    expect(result.reason).toContain(path.join(root, '.arniko', 'checks'));
    expect(result.findings).toEqual([]);
  });

  it('runs a bundle named in the environment', async () => {
    const bundle = await tree({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const previous = process.env[CHECKS_ENV];
    process.env[CHECKS_ENV] = bundle;
    try {
      const result = await new ExtensionChecksScanner().run(target(root));
      expect(result.status).toBe('completed');
      expect(result.findings).toHaveLength(1);
    } finally {
      if (previous === undefined) delete process.env[CHECKS_ENV];
      else process.env[CHECKS_ENV] = previous;
    }
  });

  it('fails the row when a document in the bundle does not validate', async () => {
    const bundle = await tree({ 'broken.check.yaml': 'id: acme/broken\nseverity: high\n' });
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const result = await new ExtensionChecksScanner({ dir: bundle }).run(target(root));

    expect(result.status).toBe('failed');
    expect(result.reason).toContain('broken.check.yaml');
  });

  it('skips a bundle with nothing to read rather than reporting a clean tree', async () => {
    const bundle = await tree({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const root = await tree({ 'app.py': 'print("hi")\n' });
    const result = await new ExtensionChecksScanner({ dir: bundle }).run(target(root));

    expect(result.status).toBe('skipped');
    expect(result.reason).toContain('acme/no-wildcard-action');
  });

  it('keeps the per-check record on the result', async () => {
    const bundle = await tree({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const result = await new ExtensionChecksScanner({ dir: bundle }).run(target(root));

    const checks = result.metadata?.['checks'] as Array<{ id: string; status: string; findings: number; files: number }>;
    expect(checks).toEqual([
      { id: 'acme/no-wildcard-action', status: 'completed', findings: 1, files: 1, documents: 0, reason: undefined },
    ]);
  });
});

describe('the contract document', () => {
  // The check's finding carries no state of its own: a scan assigns one. This
  // builds the document with no graph, which is the case where the graph has
  // nothing to say, so `present` is the answer. When a graph finds a path the
  // scan promotes the finding to `reachable` and records that path, which is the
  // graph's evidence rather than the check's.
  it('records an undisturbed extension finding as present, with scanner output as its support', async () => {
    const bundle = await tree({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const result = await new ExtensionChecksScanner({ dir: bundle }).run(target(root));

    const findings: Finding[] = result.findings.map((finding) => ({
      tool: finding.tool,
      severity: finding.severity,
      title: finding.title,
      description: finding.description,
      message: `${finding.title}: ${finding.description}`,
      file: finding.location?.file,
      line: finding.location?.line,
      rule: finding.ruleId,
      ruleId: finding.ruleId,
      evidence: typeof finding.evidence === 'string' ? finding.evidence : undefined,
    }));

    const document = buildContractDocument({
      scanId: 'scan-extension',
      status: 'completed',
      target: root,
      findings,
      scanners: [{ tool: 'custom', status: 'completed', durationMs: 1, findings: findings.length }],
    });

    expect(document.findings).toHaveLength(1);
    expect(document.findings[0]?.state).toBe('present');
    expect(document.findings[0]?.stateSupport.kind).toBe('scanner_output');
    expect(document.findings[0]?.location).toMatchObject({ file: 'main.tf', line: 4 });
  });
});
