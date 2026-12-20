import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import {
  encodeRelativeUri,
  normaliseArtifactPath,
  partialFingerprint,
  sarifFromContract,
} from '../../src/contract/sarif.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';

describe('artifact path normalization', () => {
  it('normalizes POSIX, Windows, dot segments, escapes and outside-root paths', () => {
    expect(normaliseArtifactPath('src/db.ts', '/srv/app')).toEqual({
      path: 'src/db.ts',
      outside: false,
      original: 'src/db.ts',
    });
    expect(normaliseArtifactPath('/srv/app/src/db.ts', '/srv/app')).toEqual({
      path: 'src/db.ts',
      outside: false,
      original: '/srv/app/src/db.ts',
    });
    expect(normaliseArtifactPath('/srv/app/src/db.ts', '/srv/app/')).toMatchObject({ path: 'src/db.ts' });
    expect(normaliseArtifactPath('C:\\Repo\\src\\App.ts', 'c:\\Repo')).toMatchObject({
      path: 'src/App.ts',
      outside: false,
    });
    expect(normaliseArtifactPath('src\\windows\\dir\\file.ts', '/srv/app')).toMatchObject({
      path: 'src/windows/dir/file.ts',
    });
    expect(normaliseArtifactPath('./src/./dot.ts', '/srv/app')).toMatchObject({ path: 'src/dot.ts' });
    expect(normaliseArtifactPath('src/../other.ts', '/srv/app')).toMatchObject({ path: 'other.ts' });
    expect(normaliseArtifactPath('../escape/leak.ts', '/srv/app')).toMatchObject({
      path: 'external/leak.ts',
      outside: true,
    });
    expect(normaliseArtifactPath('/outside/place/secret.ts', '/srv/app')).toMatchObject({
      path: 'external/secret.ts',
      outside: true,
    });
    expect(normaliseArtifactPath('/elsewhere/secret.ts', '/srv/app')).toMatchObject({ path: 'external/secret.ts' });
    expect(normaliseArtifactPath('D:\\other\\file.ts', 'C:\\Repo')).toMatchObject({
      path: 'external/file.ts',
      outside: true,
    });
    expect(normaliseArtifactPath('src/my file.ts', '/srv/app')).toMatchObject({ path: 'src/my file.ts' });
  });

  it('encodes each URI segment without losing separators', () => {
    expect(encodeRelativeUri('src/my file.ts')).toBe('src/my%20file.ts');
    expect(encodeRelativeUri('src\\windows\\file.ts')).toBe('src/windows/file.ts');
    expect(encodeRelativeUri('/src/absolute.ts')).toBe('src/absolute.ts');
    expect(encodeRelativeUri('C:/src/absolute.ts')).toBe('src/absolute.ts');
    expect(encodeRelativeUri('src/日本語/файл.ts')).toBe(
      `src/${encodeURIComponent('日本語')}/${encodeURIComponent('файл.ts')}`,
    );
    expect(encodeRelativeUri('src/a#b?c.ts')).toBe('src/a%23b%3Fc.ts');
  });
});

async function documentAt(root: string): Promise<ContractDocument> {
  return normaliseScan(
    {
      scanId: 'scan-relocation',
      status: 'completed',
      target: root,
      findings: [
        {
          tool: 'opengrep',
          severity: 'high',
          title: 'SQL injection',
          description: 'User input concatenated into a query',
          message: 'SQL injection: User input concatenated into a query',
          file: `${root}/src/db.ts`,
          line: 12,
          ruleId: 'arniko.sql-injection.python',
          cwe: 'CWE-89',
        },
        {
          tool: 'opengrep',
          severity: 'low',
          title: 'Weak hash',
          description: 'md5 is used',
          message: 'Weak hash: md5 is used',
          file: `${root}/src/hash.ts`,
          line: 4,
          ruleId: 'arniko.weak-crypto.python',
          cwe: 'CWE-328',
        },
      ],
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 2 }],
      startedAt: new Date('2026-11-24T09:59:58.000Z'),
      completedAt: new Date('2026-11-24T10:00:00.000Z'),
      durationMs: 2000,
      engineVersion: '0.2.1',
    },
    new JudgementProtocol(),
  );
}

describe('relocating a checkout', () => {
  it('keeps fingerprints and relative artifact URIs identical across two absolute roots', async () => {
    const parent = mkdtempSync(join(tmpdir(), 'arniko-relocation-'));
    const rootA = join(parent, 'a', 'repo');
    const rootB = join(parent, 'b', 'repo');
    for (const root of [rootA, rootB]) {
      const src = join(root, 'src');
      // The directories exist so the fixture looks like two copied checkouts.
      mkdirSync(src, { recursive: true });
      writeFileSync(join(src, 'db.ts'), 'const query = req.query.q;\n', 'utf8');
    }
    try {
      const sarifA = sarifFromContract(await documentAt(rootA), { toolVersion: '0.2.1' });
      const sarifB = sarifFromContract(await documentAt(rootB), { toolVersion: '0.2.1' });

      const resultsA = sarifA.runs[0]?.results ?? [];
      const resultsB = sarifB.runs[0]?.results ?? [];
      expect(resultsA.map((result) => result.partialFingerprints)).toEqual(
        resultsB.map((result) => result.partialFingerprints),
      );
      expect(resultsA.map((result) => result.fingerprints?.['arniko/finding/2'])).toEqual(
        resultsB.map((result) => result.fingerprints?.['arniko/finding/2']),
      );
      expect(resultsA.map((result) => result.locations?.[0]?.physicalLocation.artifactLocation)).toEqual(
        resultsB.map((result) => result.locations?.[0]?.physicalLocation.artifactLocation),
      );
      expect(resultsA.map((result) => result.locations?.[0]?.physicalLocation.artifactLocation.uri)).toEqual([
        'src/db.ts',
        'src/hash.ts',
      ]);

      const serializedA = JSON.stringify(sarifA);
      const serializedB = JSON.stringify(sarifB);
      expect(serializedA).not.toContain(rootA);
      expect(serializedB).not.toContain(rootB);
      expect(serializedA).not.toContain(parent);
      expect(serializedB).not.toContain(parent);
    } finally {
      rmSync(parent, { recursive: true, force: true });
    }
  });

  it('derives a fingerprint from the normalized path and never the absolute root', () => {
    const finding = {
      scanner: 'opengrep',
      rule: 'arniko.sql-injection.python',
      cwe: 'CWE-89',
      title: 'SQL injection',
      location: { file: '/srv/a/src/db.ts', line: 12, column: null },
    } as unknown as Parameters<typeof partialFingerprint>[0];
    const moved = {
      ...finding,
      location: { file: '/srv/b/src/db.ts', line: 12, column: null },
    } as typeof finding;
    expect(partialFingerprint(finding, '/srv/a')).toBe(partialFingerprint(moved, '/srv/b'));
    expect(partialFingerprint(finding, '/srv/a')).not.toBe(
      partialFingerprint({ ...finding, title: 'Another title' } as typeof finding, '/srv/a'),
    );
  });
});
