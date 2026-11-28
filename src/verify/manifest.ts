/**
 * Framework detection.
 *
 * The generated check has to run in the framework the project already uses, so
 * the project's own manifest decides. Detection reads files and nothing else:
 * no framework is inferred from a filename or a guess, and an unreadable
 * manifest is reported rather than papered over.
 */

import { existsSync, readFileSync } from 'fs';
import { extname, join } from 'path';
import type { FrameworkDetection, FrameworkName } from './types.js';

const TS_JS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);
const PYTHON = new Set(['.py']);

function readJson(path: string): Record<string, unknown> | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function dependencyNames(manifest: Record<string, unknown>): string[] {
  const names: string[] = [];
  for (const key of ['dependencies', 'devDependencies', 'peerDependencies']) {
    const block = manifest[key];
    if (block && typeof block === 'object') names.push(...Object.keys(block));
  }
  return names;
}

/**
 * Detect the test framework for a target file, or explain why none could be
 * detected. A project that ships vitest under a workspace package manager
 * (pnpm, yarn) still lists it in `package.json`, which is what we read.
 */
export function detectFramework(
  projectRoot: string,
  targetFile: string,
): { ok: true; detection: FrameworkDetection } | { ok: false; reason: string } {
  const extension = extname(targetFile);

  if (PYTHON.has(extension)) {
    const pyproject = join(projectRoot, 'pyproject.toml');
    const requirements = join(projectRoot, 'requirements.txt');
    const setupPy = join(projectRoot, 'setup.py');
    const mentionsPytest = (path: string): boolean => {
      try {
        return /pytest/i.test(readFileSync(path, 'utf8'));
      } catch {
        return false;
      }
    };
    if (mentionsPytest(pyproject)) {
      return { ok: true, detection: { name: 'pytest', language: 'python', evidence: 'pyproject.toml mentions pytest' } };
    }
    if (mentionsPytest(requirements)) {
      return { ok: true, detection: { name: 'pytest', language: 'python', evidence: 'requirements.txt mentions pytest' } };
    }
    if (existsSync(setupPy) && mentionsPytest(setupPy)) {
      return { ok: true, detection: { name: 'pytest', language: 'python', evidence: 'setup.py mentions pytest' } };
    }
    if (existsSync(pyproject) || existsSync(requirements) || existsSync(setupPy)) {
      return {
        ok: true,
        detection: { name: 'pytest', language: 'python', evidence: 'Python project manifest without a named test runner; pytest is the default' },
      };
    }
    return { ok: false, reason: `no Python manifest (pyproject.toml, requirements.txt, setup.py) under ${projectRoot}` };
  }

  if (!TS_JS.has(extension)) {
    return { ok: false, reason: `no template generates a check for '${extension || 'extensionless'}' files` };
  }

  const manifestPath = join(projectRoot, 'package.json');
  const manifest = existsSync(manifestPath) ? readJson(manifestPath) : null;
  if (!manifest) {
    return { ok: false, reason: `no readable package.json under ${projectRoot}; cannot tell vitest from jest` };
  }

  const names = dependencyNames(manifest);
  const language = extension === '.js' || extension === '.jsx' || extension === '.mjs' || extension === '.cjs' ? 'javascript' : 'typescript';
  if (names.includes('vitest')) {
    return { ok: true, detection: { name: 'vitest', language, evidence: 'package.json lists vitest' } };
  }
  if (names.includes('jest')) {
    return { ok: true, detection: { name: 'jest', language, evidence: 'package.json lists jest' } };
  }
  return { ok: false, reason: 'package.json lists neither vitest nor jest' };
}

/** Is a package present in the directory that will be mounted as /deps? */
export function hasPackage(frameworkRoot: string, name: string): boolean {
  return existsSync(join(frameworkRoot, 'node_modules', name, 'package.json'));
}

/** Is the framework's executable present in the directory we will mount as /deps? */
export function frameworkBinary(frameworkRoot: string, framework: FrameworkName): string | null {
  const candidates: Record<FrameworkName, string[]> = {
    vitest: ['node_modules/vitest/vitest.mjs'],
    jest: ['node_modules/jest/bin/jest.js', 'node_modules/ts-jest/package.json'],
    pytest: [],
  };
  if (framework === 'jest') {
    const jest = join(frameworkRoot, 'node_modules/jest/bin/jest.js');
    return existsSync(jest) ? jest : null;
  }
  for (const relative of candidates[framework]) {
    const path = join(frameworkRoot, relative);
    if (existsSync(path)) return path;
  }
  return framework === 'pytest' ? '(python -m pytest)' : null;
}
