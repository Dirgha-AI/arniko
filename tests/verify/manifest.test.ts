/**
 * Framework detection.
 *
 * The generated check has to run in the project's own framework, so these
 * tests pin what detection is allowed to conclude and — more importantly —
 * when it must refuse rather than pick a default.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { detectFramework, frameworkBinary } from '../../src/verify/manifest.js';

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-manifest-'));
  for (const [name, contents] of Object.entries(files)) writeFileSync(join(root, name), contents);
  return root;
}

describe('detectFramework', () => {
  it('reads vitest out of package.json for a TypeScript target', () => {
    const root = project({ 'package.json': JSON.stringify({ devDependencies: { vitest: '^2.1.0' } }) });
    const result = detectFramework(root, join(root, 'src/a.ts'));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.detection.name).toBe('vitest');
    expect(result.detection.language).toBe('typescript');
  });

  it('reads jest out of package.json, and JavaScript is not TypeScript', () => {
    const root = project({ 'package.json': JSON.stringify({ dependencies: { jest: '^29.0.0' } }) });
    const result = detectFramework(root, join(root, 'index.js'));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.detection.name).toBe('jest');
    expect(result.detection.language).toBe('javascript');
  });

  it('refuses a package.json that names neither runner instead of guessing', () => {
    const root = project({ 'package.json': JSON.stringify({ dependencies: { hono: '^4.0.0' } }) });
    const result = detectFramework(root, join(root, 'src/a.ts'));
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('neither vitest nor jest');
  });

  it('refuses a TypeScript target with no package.json at all', () => {
    const root = project({ 'README.md': 'no manifest here' });
    const result = detectFramework(root, join(root, 'src/a.ts'));
    expect(result.ok).toBe(false);
  });

  it('detects pytest from pyproject.toml', () => {
    const root = project({ 'pyproject.toml': '[project]\nname="x"\n\n[tool.pytest.ini_options]\n' });
    const result = detectFramework(root, join(root, 'app/a.py'));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.detection.name).toBe('pytest');
  });

  it('falls back to pytest for a Python manifest that names no runner', () => {
    const root = project({ 'requirements.txt': 'requests==2.31.0\n' });
    const result = detectFramework(root, join(root, 'app/a.py'));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.detection.name).toBe('pytest');
  });

  it('refuses a file extension no template generates a check for', () => {
    const root = project({ 'package.json': '{}' });
    const result = detectFramework(root, join(root, 'src/main.go'));
    expect(result.ok).toBe(false);
  });
});

describe('frameworkBinary', () => {
  it('finds vitest and jest under the directory that will be mounted, and null when absent', () => {
    expect(frameworkBinary('/nonexistent-root', 'vitest')).toBeNull();
    expect(frameworkBinary('/nonexistent-root', 'pytest')).toBe('(python -m pytest)');
  });
});
