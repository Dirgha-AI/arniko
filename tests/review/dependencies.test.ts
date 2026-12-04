/**
 * The review's OSV pass, with the network replaced by fixed bytes.
 *
 * These tests pin the four cases a pipeline depends on: a vulnerable package is
 * a finding with a fixed version and a source, a clean answer is only clean when
 * OSV actually answered, a malformed or timed-out answer is not clean, and a
 * tree with no supported lockfile says so instead of reporting zero findings.
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { scanOsvDependencies, type OsvScanResult } from '../../src/dependencies/osv/scan.js';
import type { OsvFetch } from '../../src/dependencies/osv/query.js';
import { noneReviewer } from '../../src/review/reviewer.js';
import { decideVerdict, renderReceiptMarkdown, verifyReceipt } from '../../src/review/receipt.js';
import { osvContractDocument, reviewDependencyRecord } from '../../src/review/dependencies.js';
import { runReview } from '../../src/review/run.js';

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function temporary(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  worked.push(dir);
  return dir;
}

const LOCKFILE = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'fixture', version: '1.0.0' },
    'node_modules/lodash': { version: '4.17.20' },
  },
});

const ADVISORY = {
  id: 'GHSA-29mw-wpgm-hmr9',
  summary: 'Regular Expression Denial of Service in lodash',
  aliases: ['CVE-2020-8203'],
  published: '2020-07-21T00:00:00Z',
  modified: '2024-01-01T00:00:00Z',
  database_specific: { severity: 'HIGH' },
  references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-29mw-wpgm-hmr9' }],
  affected: [
    {
      package: { ecosystem: 'npm', name: 'lodash' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    },
  ],
};

interface Call {
  url: string;
  body: string | null;
}

function fetchFor(
  batch: unknown,
  details: Record<string, unknown> = {},
  calls: Call[] = [],
): OsvFetch {
  return async (url, init) => {
    calls.push({ url, body: init.body ?? null });
    if (url.endsWith('/querybatch')) {
      return { ok: true, status: 200, text: async () => JSON.stringify(batch) };
    }
    const id = decodeURIComponent(url.split('/vulns/')[1] ?? '');
    const record = details[id];
    if (!record) return { ok: false, status: 404, text: async () => '' };
    return { ok: true, status: 200, text: async () => JSON.stringify(record) };
  };
}

const batchOne = (vulns: Array<{ id: string; modified?: string }>) => ({
  results: [{ vulns }],
});

async function scanWithLockfile(fetchImpl: OsvFetch, extra: Record<string, unknown> = {}): Promise<OsvScanResult> {
  const dir = temporary('arniko-osv-scan-');
  writeFileSync(join(dir, 'package-lock.json'), LOCKFILE);
  return scanOsvDependencies({ projectPath: dir, cacheDir: null, fetchImpl, ...extra });
}

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function repository(files: Record<string, string>): string {
  const dir = temporary('arniko-osv-review-');
  git(dir, ['init', '-q']);
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src/app.ts'), 'export const base = true;\n');
  git(dir, ['add', '-A']);
  git(dir, ['-c', 'user.email=review@test', '-c', 'user.name=Review', 'commit', '-qm', 'base']);
  for (const [path, text] of Object.entries(files)) {
    const target = join(dir, path);
    mkdirSync(join(target, '..'), { recursive: true });
    writeFileSync(target, text);
  }
  git(dir, ['add', '-A']);
  git(dir, ['-c', 'user.email=review@test', '-c', 'user.name=Review', 'commit', '-qm', 'head']);
  return dir;
}

async function emptyDocument(): Promise<ContractDocument> {
  return normaliseScan({
    scanId: 'review_osv_test',
    status: 'completed',
    target: 'snapshot',
    findings: [],
    scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 0 }],
    startedAt: new Date('2026-12-04T00:00:00.000Z'),
    completedAt: new Date('2026-12-04T00:00:01.000Z'),
    durationMs: 1000,
  });
}

describe('a vulnerable locked package', () => {
  it('maps the advisory to a finding with package, version, fixed version and source', async () => {
    const calls: Call[] = [];
    const result = await scanWithLockfile(fetchFor(batchOne([{ id: ADVISORY.id }]), { [ADVISORY.id]: ADVISORY }, calls));

    expect(result.status).toBe('complete');
    expect(result.lockfiles).toEqual([{ ecosystem: 'npm', files: ['package-lock.json'] }]);
    expect(result.queried).toBe(1);
    expect(result.answered).toBe(1);
    expect(result.findings).toHaveLength(1);

    const finding = result.findings[0];
    expect(finding?.id).toBe('CVE-2020-8203');
    expect(finding?.advisoryIds).toEqual([ADVISORY.id]);
    expect(finding?.package).toEqual({
      ecosystem: 'npm',
      name: 'lodash',
      version: '4.17.20',
      purl: 'pkg:npm/lodash@4.17.20',
    });
    expect(finding?.fixedIn).toEqual(['4.17.21']);
    expect(finding?.source).toBe('osv');
    expect(finding?.sourceUrl).toBe(`https://osv.dev/vulnerability/${ADVISORY.id}`);
    expect(finding?.origin.file).toBe('package-lock.json');
    expect(finding?.state).toBe('present');

    // The batch really carried the pinned version, not just the name.
    const batchCall = calls.find((call) => call.url.endsWith('/querybatch'));
    expect(batchCall?.body).toContain('"version":"4.17.20"');
    expect(batchCall?.body).toContain('"ecosystem":"npm"');

    const record = reviewDependencyRecord(result);
    expect(record.status).toBe('complete');
    expect(record.findings[0]?.fixedIn).toEqual(['4.17.21']);
    expect(record.contract?.document).toBe('arniko.findings/2');

    const document = osvContractDocument(result);
    expect(document.findings).toHaveLength(1);
    expect(document.findings[0]?.state).toBe('present');
    expect(document.findings[0]?.category).toBe('dependency_vulnerability');

    const repo = repository({ 'package-lock.json': LOCKFILE });
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: noneReviewer(),
      scan: async () => ({ document: await emptyDocument() }),
      graph: () => null,
      dependencyScan: async () => result,
    });
    expect(run.receipt.dependencies?.status).toBe('complete');
    expect(run.receipt.dependencies?.findings[0]?.fixedIn).toEqual(['4.17.21']);
    expect(run.briefs.some((brief) => brief.text.includes('Dependencies (OSV): complete'))).toBe(true);
    expect(run.briefs.some((brief) => brief.text.includes('lodash@4.17.20'))).toBe(true);
    expect(renderReceiptMarkdown(run.receipt)).toContain('lodash@4.17.20');
    expect(verifyReceipt(JSON.parse(JSON.stringify(run.receipt))).ok).toBe(true);
  });
});

describe('a clean answer', () => {
  it('is clean only when OSV answered for the package', async () => {
    const result = await scanWithLockfile(fetchFor({ results: [{}] }));

    expect(result.status).toBe('complete');
    expect(result.answered).toBe(1);
    expect(result.failed).toBe(0);
    expect(result.findings).toEqual([]);
    expect(result.unknown).toEqual([]);

    const record = reviewDependencyRecord(result);
    expect(record.status).toBe('complete');
    expect(record.findings).toEqual([]);
    expect(record.unknown).toEqual([]);

    const document = osvContractDocument(result);
    expect(document.findings).toEqual([]);
    expect(document.coverage.completed).toBe(1);
  });
});

describe('a malformed database answer', () => {
  it('is never reported as a clean tree', async () => {
    const result = await scanWithLockfile(fetchFor({ oops: true }));

    expect(result.status).toBe('failed');
    expect(result.answered).toBe(0);
    expect(result.findings).toEqual([]);
    expect(result.unknown).toHaveLength(1);
    expect(result.unknown[0]?.reason).toBe('osv_query_failed');
    expect(result.unknown[0]?.detail).toContain('results');

    const record = reviewDependencyRecord(result);
    expect(record.status).toBe('failed');
    expect(record.unknown[0]?.state).toBe('unknown');

    const document = osvContractDocument(result);
    expect(document.findings.every((finding) => finding.state === 'unknown')).toBe(true);
    expect(document.states.present).toBe(0);

    expect(
      decideVerdict({
        available: true,
        units: 1,
        unitsUnreviewed: 0,
        dependenciesIncomplete: result.status !== 'complete',
        findings: [],
      }),
    ).toBe('incomplete');
  });
});

describe('a timed-out database answer', () => {
  it('keeps the package unchecked and marks the review incomplete', async () => {
    const fetchImpl: OsvFetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          const error = new Error('aborted');
          error.name = 'AbortError';
          reject(error);
        });
      });

    const result = await scanWithLockfile(fetchImpl, { timeoutMs: 10 });

    expect(result.status).toBe('failed');
    expect(result.unknown[0]?.detail).toContain('did not answer within 10ms');
    expect(result.reason).toContain('no package is known clean');

    expect(
      decideVerdict({
        available: true,
        units: 1,
        unitsUnreviewed: 0,
        dependenciesIncomplete: true,
        findings: [],
      }),
    ).toBe('incomplete');
  });
});

describe('offline mode', () => {
  it('does not call the network and reports a cache miss as unchecked', async () => {
    const calls: Call[] = [];
    const cache = temporary('arniko-osv-cache-');
    const fetchImpl: OsvFetch = async (url, init) => {
      calls.push({ url, body: init.body ?? null });
      throw new Error('the network must not be touched in offline mode');
    };

    const result = await scanWithLockfile(fetchImpl, { offline: true, cacheDir: cache });

    expect(calls).toEqual([]);
    expect(result.status).toBe('failed');
    expect(result.answered).toBe(0);
    expect(result.unknown[0]?.detail).toContain('offline mode');
    expect(result.cache.offline).toBe(true);
    expect(result.reason).toContain('no package is known clean');
  });

  it('uses a cached answer offline and still reports the advisory', async () => {
    const cache = temporary('arniko-osv-cache-filled-');
    const onlineCalls: Call[] = [];
    const online = await scanWithLockfile(
      fetchFor(batchOne([{ id: ADVISORY.id }]), { [ADVISORY.id]: ADVISORY }, onlineCalls),
      { cacheDir: cache },
    );
    expect(online.status).toBe('complete');
    expect(onlineCalls.length).toBe(2);

    const offlineCalls: Call[] = [];
    const offline = await scanWithLockfile(
      async (url, init) => {
        offlineCalls.push({ url, body: init.body ?? null });
        throw new Error('offline read must not call the network');
      },
      { offline: true, cacheDir: cache },
    );

    expect(offlineCalls).toEqual([]);
    expect(offline.status).toBe('complete');
    expect(offline.answered).toBe(1);
    expect(offline.findings[0]?.fixedIn).toEqual(['4.17.21']);
    expect(offline.cache.hits).toBeGreaterThan(0);
  });
});

describe('a tree with no supported lockfile', () => {
    it('is skipped with unsupported lockfiles and never queried', async () => {
    const dir = temporary('arniko-osv-unsupported-');
    writeFileSync(join(dir, 'composer.lock'), '{"packages": []}\n');
    writeFileSync(join(dir, 'Gemfile.lock'), 'GEM\n  remote: https://rubygems.org/\n');
    const calls: Call[] = [];

    const result = await scanOsvDependencies({
      projectPath: dir,
      cacheDir: null,
      fetchImpl: fetchFor({ results: [] }, {}, calls),
    });

    expect(result.status).toBe('skipped');
    expect(result.queried).toBe(0);
    expect(result.answered).toBe(0);
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('no supported lockfile');
    expect(result.reason).toContain('npm');
    expect(calls).toEqual([]);

    const record = reviewDependencyRecord(result);
    expect(record.status).toBe('skipped');
    expect(record.reason).toContain('no supported lockfile');

    const document = osvContractDocument(result);
    expect(document.scanners[0]?.status).toBe('skipped');
    expect(document.findings).toEqual([]);
  });
});
