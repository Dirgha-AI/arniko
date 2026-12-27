/**
 * Release tags against the version they name.
 *
 * The repository test reads the tags the clone carries. A shallow clone with no
 * tags skips it rather than passing on an empty list, and the supply-chain job
 * fetches the full history so the check runs on every merge.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { compareVersions, detectTagDrift, parseTagVersion, type TagObservation } from '../../src/supplychain/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

describe('tag parsing and ordering', () => {
  it('reads the version a vX.Y.Z tag names and refuses anything else', () => {
    expect(parseTagVersion('v0.3.0')).toBe('0.3.0');
    expect(parseTagVersion('v0.3.0-pilot.1')).toBe('0.3.0-pilot.1');
    expect(parseTagVersion('0.3.0')).toBeNull();
    expect(parseTagVersion('release-0.3.0')).toBeNull();
  });

  it('orders versions by their numeric core and puts a pre-release before its release', () => {
    expect(compareVersions('0.3.0', '0.2.3')).toBeGreaterThan(0);
    expect(compareVersions('0.2.10', '0.2.9')).toBeGreaterThan(0);
    expect(compareVersions('0.3.0-pilot.1', '0.3.0')).toBeLessThan(0);
    expect(compareVersions('0.3.0', '0.3.0')).toBe(0);
  });

  it('orders pre-release identifiers numerically and keeps the whole suffix', () => {
    expect(compareVersions('0.3.0-pilot.10', '0.3.0-pilot.2')).toBeGreaterThan(0);
    expect(compareVersions('0.3.0-rc-1', '0.3.0-rc-2')).toBeLessThan(0);
    expect(compareVersions('0.3.0-rc-1', '0.3.0-rc-1')).toBe(0);
  });
});

describe('tag drift', () => {
  const canonical = '0.3.0';

  it('passes when every tag names the version its commit carries', () => {
    const report = detectTagDrift({
      canonical,
      tags: [
        { tag: 'v0.2.2', version: '0.2.2', onMain: true },
        { tag: 'v0.3.0', version: '0.3.0', onMain: true },
      ],
    });
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
  });

  it('fails a tag whose commit carries a different version', () => {
    const report = detectTagDrift({ canonical, tags: [{ tag: 'v0.2.2', version: '0.2.1', onMain: true }] });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'tags/version-mismatch', severity: 'error' }));
  });

  it('fails a tag that names a version newer than package.json', () => {
    const report = detectTagDrift({ canonical: '0.2.2', tags: [{ tag: 'v0.2.3', version: '0.2.3', onMain: false }] });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'tags/ahead-of-package', severity: 'error' }));
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'tags/not-on-main', severity: 'warning' }));
  });

  it('fails a tag whose commit has no readable package.json version', () => {
    const report = detectTagDrift({ canonical, tags: [{ tag: 'v0.2.0', version: null, onMain: true }] });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'tags/unreadable-version', severity: 'error' }));
  });

  it('warns on a tag outside the checked branch without failing the check', () => {
    const report = detectTagDrift({ canonical, tags: [{ tag: 'v0.2.2', version: '0.2.2', onMain: false }] });
    expect(report.ok).toBe(true);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'tags/not-on-main', severity: 'warning' }));
  });

  it('warns when the repository carries no tags at all', () => {
    const report = detectTagDrift({ canonical, tags: [] });
    expect(report.ok).toBe(true);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'tags/no-tags', severity: 'warning' }));
  });
});

function repoTags(): TagObservation[] | null {
  try {
    const names = execFileSync('git', ['tag', '--list'], { cwd: repoRoot, encoding: 'utf8' })
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '');
    if (names.length === 0) return null;
    return names.map((tag) => {
      let version: string | null = null;
      try {
        const text = execFileSync('git', ['show', `${tag}:package.json`], { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
        version = (JSON.parse(text) as { version?: string }).version ?? null;
      } catch {
        version = null;
      }
      let onMain = false;
      try {
        execFileSync('git', ['merge-base', '--is-ancestor', tag, 'HEAD'], { cwd: repoRoot, stdio: 'ignore' });
        onMain = true;
      } catch {
        onMain = false;
      }
      return { tag, version, onMain };
    });
  } catch {
    return null;
  }
}

const tags = repoTags();

describe.skipIf(tags === null)('the tags in this repository', () => {
  it('name the version their commit carries and never a version newer than package.json', () => {
    const canonical = (JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { version: string }).version;
    const report = detectTagDrift({ canonical, tags: tags ?? [] });
    expect(report.findings.filter((finding) => finding.severity === 'error')).toEqual([]);
  });
});
