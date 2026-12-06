/**
 * The version doctor reads four claims and reports where they disagree.
 *
 * These tests build a checkout on disk with a package, docs, a built artifact
 * and a synthetic git state, so no test needs a real tag or a build.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectVersions, renderVersionDoctor } from '../../src/version/doctor.js';
import type { GitState } from '../../src/version/git.js';

const roots: string[] = [];

function checkout(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-version-'));
  roots.push(root);
  write(root, 'package.json', JSON.stringify({ name: '@dirgha/arniko', version: '0.2.1' }));
  write(root, 'docs/distribution.md', '| `dirgha-arniko-0.2.1.tgz` | `npm pack` |\n');
  write(root, 'docs/docker.md', 'ghcr.io/dirgha-ai/arniko:0.2.1\n');
  write(root, 'docs/ci.md', 'ARNIKO_TARBALL: dirgha-arniko-0.2.1.tgz\n');
  write(root, 'INSTALL-OFFLINE.md', '# Installing Arniko v0.2.1 with no network\n');
  // The compiled `/health` payload derives its version from package.json now, so
  // this fixture matches the real build rather than carrying a literal claim.
  write(root, 'dist/app.js', "const body = { status: 'ok', version: (0, release_js_1.releaseVersion)(), commit: buildCommit() };\n");
  write(root, 'dist/index.js', '/**\n * @dirgha/arniko v0.2.1 - Security scanner\n */\n');
  return root;
}

function write(root: string, path: string, text: string): void {
  const target = join(root, path);
  mkdirSync(join(target, '..'), { recursive: true });
  writeFileSync(target, text);
}

const GIT: GitState = {
  available: true,
  reason: null,
  commit: 'a'.repeat(40),
  shortCommit: 'aaaaaaa',
  branch: 'main',
  tag: 'v0.2.1',
  nearestTag: 'v0.2.1',
  describe: 'v0.2.1',
  dirty: false,
  aheadOfTag: 0,
};

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe('the version doctor', () => {
  it('reports four agreeing claims as consistent', () => {
    const root = checkout();
    const report = inspectVersions(root, { git: GIT });
    expect(report.package.version).toBe('0.2.1');
    expect(report.docs.claimed).toBe('0.2.1');
    expect(report.artifact.version).toBe('0.2.1');
    expect(report.git.nearestTag).toBe('v0.2.1');
    expect(report.drift).toEqual([]);
    expect(report.problems).toEqual([]);
    expect(report.consistent).toBe(true);
  });

  it('does not call a /health payload that derives its version an unread claim', () => {
    const root = checkout();
    const report = inspectVersions(root, { git: GIT });
    // The payload reads package.json at runtime, so there is no independent
    // literal to compare and no problem to report; the entry header still names
    // the build's version and agrees with the package.
    expect(report.problems).toEqual([]);
    expect(report.artifact.sources.map((claim) => claim.path)).not.toContain('dist/app.js');
    expect(report.artifact.version).toBe('0.2.1');
  });

  it('names a built artifact that was compiled at another version', () => {
    const root = checkout();
    write(root, 'dist/index.js', '/**\n * @dirgha/arniko v0.2.0 - Security scanner\n */\n');
    const report = inspectVersions(root, { git: GIT });
    expect(report.drift.some((entry) => entry.field === 'artifact' && entry.actual === '0.2.0')).toBe(true);
    expect(report.consistent).toBe(false);
  });

  it('names docs that still install a different release', () => {
    const root = checkout();
    write(root, 'docs/distribution.md', '| `dirgha-arniko-0.2.0.tgz` | `npm pack` |\n');
    const report = inspectVersions(root, { git: GIT });
    expect(report.docs.claimed).toBeNull();
    expect(report.drift.some((entry) => entry.field === 'docs' && entry.actual === '0.2.0')).toBe(true);
    expect(report.drift.some((entry) => entry.field === 'docs' && /disagree/.test(entry.detail))).toBe(true);
  });

  it('names a nearest tag that is not the package version', () => {
    const root = checkout();
    const report = inspectVersions(root, { git: { ...GIT, nearestTag: 'v0.2.0', tag: null, describe: 'v0.2.0' } });
    expect(report.drift.some((entry) => entry.field === 'tag' && entry.actual === '0.2.0')).toBe(true);
    expect(report.consistent).toBe(false);
  });

  it('warns when HEAD has moved past the tag without calling it drift', () => {
    const root = checkout();
    const report = inspectVersions(root, { git: { ...GIT, tag: null, describe: 'v0.2.1-29-gd78b7cf', aheadOfTag: 29 } });
    expect(report.drift).toEqual([]);
    expect(report.warnings.join('\n')).toMatch(/29 commit\(s\) past v0\.2\.1/);
    expect(report.consistent).toBe(true);
  });

  it('reports a missing manifest as a problem rather than a zero version', () => {
    const root = checkout();
    rmSync(join(root, 'package.json'));
    const report = inspectVersions(root, { git: GIT });
    expect(report.package.version).toBeNull();
    expect(report.problems.join('\n')).toMatch(/no package\.json/);
    expect(report.consistent).toBe(false);
  });

  it('reads without changing a single file', () => {
    const root = checkout();
    const before = ['package.json', 'docs/distribution.md', 'dist/app.js'].map((path) => readFileSync(join(root, path), 'utf8'));
    inspectVersions(root, { git: GIT });
    const after = ['package.json', 'docs/distribution.md', 'dist/app.js'].map((path) => readFileSync(join(root, path), 'utf8'));
    expect(after).toEqual(before);
  });

  it('prints the four claims and the drift in the terminal report', () => {
    const root = checkout();
    const report = inspectVersions(root, { git: { ...GIT, nearestTag: 'v0.2.0', tag: null } });
    const text = renderVersionDoctor(report);
    expect(text).toContain('package.json     0.2.1');
    expect(text).toContain('git commit');
    expect(text).toContain('docs claimed');
    expect(text).toContain('built artifact');
    expect(text).toContain('drift:');
    expect(text).toContain('consistent: no');
  });
});
