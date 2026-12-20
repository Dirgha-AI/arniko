/**
 * The published rule/language matrix against the packs it describes.
 *
 * Both artifacts are generated from the same function, so the check is not only
 * that the files exist: the committed JSON and Markdown must equal what the
 * shipped packs and registries produce now. A rule added without regenerating
 * the matrix fails here, and so does a hand edit to either page.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  RULE_MATRIX_DOC,
  RULE_MATRIX_JSON,
  RULE_MATRIX_SCHEMA,
  buildRuleMatrix,
  renderRuleMatrixMarkdown,
} from '../../src/benchmark/ruleMatrix.js';
import { loadChecks, iacPackDirectory } from '../../src/iac/index.js';
import { scanners } from '../../src/scanners/index.js';
import { loadSecretPack } from '../../src/secrets/pack.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const SCRIPT = join(REPO, 'scripts', 'scanner-matrix.ts');
const matrix = buildRuleMatrix();

describe('the rule and language matrix', () => {
  it('passes its own check command, so the committed files are current', () => {
    const output = execFileSync(process.execPath, ['--import', 'tsx', SCRIPT, '--check'], {
      cwd: REPO,
      encoding: 'utf8',
    });
    expect(output).toContain(`rule matrix matches ${RULE_MATRIX_SCHEMA}`);
  });

  it('is exactly what the shipped packs generate now', () => {
    expect(matrix.schema).toBe(RULE_MATRIX_SCHEMA);
    expect(readFileSync(join(REPO, RULE_MATRIX_JSON), 'utf8')).toBe(`${JSON.stringify(matrix, null, 2)}\n`);
    expect(readFileSync(join(REPO, RULE_MATRIX_DOC), 'utf8')).toBe(renderRuleMatrixMarkdown(matrix));
  });

  it('states the counts the loaders actually return', () => {
    const secrets = loadSecretPack();
    expect(matrix.scanners['arniko-secrets'].pack.rules).toBe(secrets.rules.length);
    expect(matrix.scanners['arniko-secrets'].pack.version).toBe(secrets.version);
    expect(matrix.scanners['arniko-secrets'].pack.providers).toBe(new Set(secrets.rules.map((rule) => rule.provider)).size);
    expect(matrix.scanners['arniko-secrets'].pack.denylist).toBe(secrets.denylist.length);

    const checks = loadChecks(iacPackDirectory()).checks;
    expect(matrix.scanners['arniko-iac'].totalChecks).toBe(checks.length);
    const byFramework: Record<string, number> = {};
    for (const check of checks) byFramework[check.framework] = (byFramework[check.framework] ?? 0) + 1;
    expect(matrix.scanners['arniko-iac'].frameworks).toEqual(
      Object.fromEntries(Object.entries(byFramework).sort(([a], [b]) => a.localeCompare(b))),
    );
  });

  it('lists every registered in-process scanner and every SAST language', () => {
    const represented = new Set([
      'arniko-secrets',
      'arniko-iac',
      'dependencies',
      ...matrix.scanners.otherInProcess.map((entry) => entry.id),
    ]);
    for (const [id, entry] of Object.entries(scanners)) {
      if (entry.transport === 'in-process') expect(represented.has(id), `${id} is missing from the matrix`).toBe(true);
    }
    expect(matrix.scanners['first-party-sast'].languages.length).toBeGreaterThanOrEqual(12);
    for (const language of matrix.scanners['first-party-sast'].languages) {
      expect(language.rules, language.language).toBeGreaterThan(0);
      expect(language.classes.length, language.language).toBeGreaterThan(0);
    }
    const extra = matrix.scanners['first-party-sast'].packs.find((pack) => pack.id === 'arniko-extra');
    expect(extra?.version).toBe('1.0.0');
    expect(extra?.classes).toContain('insecure-tls');
    expect(extra?.classes).toContain('ssrf-request-url');
  });
});
