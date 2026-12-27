import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { normaliseScan } from '../../src/contract/normalise.js';
import { ruleSlug, sarifFromContract } from '../../src/contract/sarif.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { contractFixture, sarifFixture } from './fixtures.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));

describe('SARIF determinism and rule metadata', () => {
  it('renders the same bytes three times and keeps partial fingerprints stable', () => {
    const document = contractFixture('suppressed');
    const runs = [0, 1, 2].map(() => JSON.stringify(sarifFromContract(document, { toolVersion: '0.2.1' }), null, 2));
    expect(runs[1]).toBe(runs[0]);
    expect(runs[2]).toBe(runs[0]);

    const fingerprints = [0, 1, 2].map(() =>
      (sarifFromContract(document, { toolVersion: '0.2.1' }).runs[0]?.results ?? []).map(
        (result) => result.partialFingerprints?.['arniko/finding/v2'],
      ),
    );
    expect(fingerprints[1]).toEqual(fingerprints[0]);
    expect(fingerprints[2]).toEqual(fingerprints[0]);
    for (const fingerprint of fingerprints[0] ?? []) {
      expect(typeof fingerprint).toBe('string');
      expect((fingerprint ?? '').length).toBeGreaterThan(0);
    }
  });

  it('re-normalizes the same input three times to the same SARIF and fingerprints', async () => {
    const input = {
      scanId: 'scan-rerun',
      status: 'completed' as const,
      target: '/srv/app',
      findings: [
        {
          tool: 'opengrep',
          severity: 'high' as const,
          title: 'SQL injection',
          description: 'User input concatenated into a query',
          message: 'SQL injection: User input concatenated into a query',
          file: '/srv/app/src/db.ts',
          line: 12,
          ruleId: 'arniko.sql-injection.python',
          cwe: 'CWE-89',
          remediation: 'Parameterise the query.',
        },
      ],
      scanners: [{ tool: 'opengrep', status: 'completed' as const, durationMs: 10, findings: 1 }],
      startedAt: new Date('2026-11-24T09:59:58.000Z'),
      completedAt: new Date('2026-11-24T10:00:00.000Z'),
      durationMs: 2000,
      engineVersion: '0.2.1',
    };
    const rendered: string[] = [];
    const fingerprints: Array<string | undefined> = [];
    for (let run = 0; run < 3; run += 1) {
      const document = await normaliseScan(input, new JudgementProtocol());
      const sarif = sarifFromContract(document, { toolVersion: '0.2.1' });
      rendered.push(JSON.stringify(sarif, null, 2));
      fingerprints.push(sarif.runs[0]?.results[0]?.partialFingerprints?.['arniko/finding/v2']);
    }
    expect(rendered[1]).toBe(rendered[0]);
    expect(rendered[2]).toBe(rendered[0]);
    expect(fingerprints[1]).toBe(fingerprints[0]);
    expect(fingerprints[2]).toBe(fingerprints[0]);
    expect(fingerprints[0]).toBeTruthy();
  });

  it('sorts rules by id, sets ruleIndex, and resolves every result to its rule', () => {
    const run = sarifFixture('mixed-rules').runs[0];
    const rules = run?.tool.driver.rules ?? [];
    const ids = rules.map((rule) => rule.id);
    expect(ids).toEqual([...ids].sort());
    for (const result of run?.results ?? []) {
      const index = ids.indexOf(result.ruleId);
      expect(index).toBeGreaterThanOrEqual(0);
      expect(result.ruleIndex).toBe(index);
    }
  });

  it('writes deterministic rule metadata, help anchors and max-severity default levels', () => {
    const sarif = sarifFixture('mixed-rules');
    const run = sarif.runs[0];
    const rules = run?.tool.driver.rules ?? [];
    for (const rule of rules) {
      expect(rule.name).toMatch(/^arniko_[a-z0-9_]+$/);
      expect(rule.name.length).toBeGreaterThan('arniko_'.length);
      expect(rule.helpUri.length).toBeGreaterThan(0);
      expect(rule.shortDescription.text.length).toBeGreaterThan(0);
      expect(rule.fullDescription?.text.length ?? 0).toBeGreaterThan(0);
      expect(rule.help?.text.length ?? 0).toBeGreaterThan(0);
      const tags = rule.properties?.tags ?? [];
      expect(tags).toEqual([...new Set(tags)].sort());
    }

    const xss = rules.find((rule) => rule.id === 'CWE-79');
    expect(xss?.defaultConfiguration?.level).toBe('warning');
    expect(xss?.helpUri).toBe('https://cwe.mitre.org/data/definitions/79.html');

    const sqli = rules.find((rule) => rule.id === 'CWE-89');
    expect(sqli?.defaultConfiguration?.level).toBe('error');
    expect(sqli?.helpUri).toBe('https://cwe.mitre.org/data/definitions/89.html');
    expect(sqli?.help?.text).toContain('Parameterise the query.');

    const custom = rules.find((rule) => rule.id === 'custom.lint.rule');
    expect(custom?.defaultConfiguration?.level).toBe('warning');
    expect(custom?.helpUri).toBe(
      `https://github.com/Dirgha-AI/arniko/blob/main/docs/rules.md#${ruleSlug('custom.lint.rule')}`,
    );
    expect(custom?.name).toBe(`arniko_${ruleSlug('custom.lint.rule')}`);

    expect(run?.tool.driver.semanticVersion).toBe('0.2.1');
    expect(run?.tool.driver.organization).toBe('Dirgha');
    expect(run?.tool.driver.informationUri).toBe('https://github.com/Dirgha-AI/arniko');
  });

  it('takes the highest severity under a rule regardless of finding order', () => {
    const document = contractFixture('mixed-rules');
    const reversed = { ...document, findings: [...document.findings].reverse() };
    const run = sarifFromContract(reversed, { toolVersion: '0.2.1' }).runs[0];
    const sqli = run?.tool.driver.rules.find((rule) => rule.id === 'CWE-89');
    expect(sqli?.defaultConfiguration?.level).toBe('error');
    const xss = run?.tool.driver.rules.find((rule) => rule.id === 'CWE-79');
    expect(xss?.defaultConfiguration?.level).toBe('warning');
  });

  it('omits semanticVersion when the version does not parse as SemVer', () => {
    const run = sarifFixture('empty', { toolVersion: 'dev-build' }).runs[0];
    expect(run?.tool.driver.version).toBe('dev-build');
    expect(run?.tool.driver.semanticVersion).toBeUndefined();
  });

  it('has a docs anchor for every shipped rule id', () => {
    const docs = readFileSync(join(ROOT, 'docs', 'rules.md'), 'utf8');
    const ids = new Set<string>();
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const path = join(dir, entry);
        if (statSync(path).isDirectory()) walk(path);
        else if (entry.endsWith('.yml') || entry.endsWith('.yaml')) {
          // Rule, denylist, check and probe ids carry a docs anchor. Allowlist
          // ids are suppression names, not rules, and have no anchor.
          const document = parse(readFileSync(path, 'utf8')) as {
            rules?: Array<{ id?: string }>;
            denylist?: Array<{ id?: string }>;
            checks?: Array<{ id?: string }>;
            probes?: Array<{ id?: string }>;
          } | null;
          for (const group of [document?.rules, document?.denylist, document?.checks, document?.probes]) {
            for (const entry of group ?? []) if (entry.id) ids.add(entry.id);
          }
        }
      }
    };
    walk(join(ROOT, 'rules'));
    expect(ids.size).toBeGreaterThan(0);
    for (const id of ids) {
      expect(docs, `docs/rules.md has no anchor for ${id}`).toContain(`<a id="${ruleSlug(id)}"></a>`);
    }
  });
});
