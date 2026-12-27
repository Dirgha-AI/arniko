/**
 * Rule-defined fixes: a rule's own `fix:` applied to the range the engine
 * reported, through the same merge, parse check, diff and write path as a
 * recipe's edit.
 *
 * The cases that matter are the ones a naive text replacement gets wrong: a
 * non-ASCII character before the match (the engine reports byte offsets, the
 * editor works in JavaScript string indices), an empty fix that deletes code,
 * a language the engine cannot re-parse, and a rule-defined fix that must win
 * over a generic recipe for the same class.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ScanFinding } from '../../src/types/index.js';
import { autofixFindings, RULE_DEFINED_FIX_ID } from '../../src/autofix/index.js';

function scratch(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-rule-fix-'));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(root, name), text);
  return root;
}

function finding(file: string, line: number, extra: Partial<ScanFinding> = {}): ScanFinding {
  return {
    id: 'f1',
    tool: 'opengrep',
    severity: 'medium',
    title: 'Use sys.exit',
    description: 'Use sys.exit over the built-in exit',
    ruleId: 'use-sys-exit',
    location: { file, line, column: 1 },
    ...extra,
  };
}

describe('a rule-defined fix replaces the range the engine reported', () => {
  it('previews the patch without writing when write is false', async () => {
    const root = scratch({ 'app.py': 'import sys\nexit(1)\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 2, {
            fix: 'sys.exit(1)',
            fixRange: {
              start: { line: 2, column: 1, offset: 11 },
              end: { line: 2, column: 8, offset: 18 },
            },
          }),
        ],
        { root },
      );
      expect(report.complete).toBe(true);
      expect(report.summary.patched).toBe(1);
      expect(report.outcomes[0]?.recipeId).toBe(RULE_DEFINED_FIX_ID);
      expect(report.patches).toHaveLength(1);
      expect(report.patches[0]?.diff).toContain('-exit(1)');
      expect(report.patches[0]?.diff).toContain('+sys.exit(1)');
      expect(report.patches[0]?.written).toBeUndefined();
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\nexit(1)\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('writes the patched source when write is true', async () => {
    const root = scratch({ 'app.py': 'import sys\nexit(1)\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 2, {
            fix: 'sys.exit(1)',
            fixRange: {
              start: { line: 2, column: 1, offset: 11 },
              end: { line: 2, column: 8, offset: 18 },
            },
          }),
        ],
        { root, write: true },
      );
      expect(report.complete).toBe(true);
      expect(report.patches[0]?.written).toBe(true);
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\nsys.exit(1)\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reads byte offsets as UTF-8 bytes, not string indices', async () => {
    // `x = "héllo"; exit(1)` is 24 JavaScript characters before `exit`, but 25
    // UTF-8 bytes. Using the byte offset as a string index would edit one
    // character late and still parse.
    const root = scratch({ 'app.py': 'import sys\nx = "héllo"; exit(1)\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 2, {
            fix: 'sys.exit(1)',
            fixRange: {
              start: { line: 2, column: 15, offset: 25 },
              end: { line: 2, column: 22, offset: 32 },
            },
          }),
        ],
        { root, write: true },
      );
      expect(report.complete).toBe(true);
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\nx = "héllo"; sys.exit(1)\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('falls back to the line and byte column when no offset is reported', async () => {
    const root = scratch({ 'app.py': 'import sys\nx = "héllo"; exit(1)\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 2, {
            fix: 'sys.exit(1)',
            fixRange: {
              start: { line: 2, column: 15 },
              end: { line: 2, column: 22 },
            },
          }),
        ],
        { root, write: true },
      );
      expect(report.complete).toBe(true);
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\nx = "héllo"; sys.exit(1)\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('applies an empty fix as a deletion', async () => {
    const root = scratch({ 'app.py': 'import sys\nexit(1)\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 2, {
            fix: '',
            fixRange: {
              start: { line: 2, column: 1, offset: 11 },
              end: { line: 2, column: 8, offset: 18 },
            },
          }),
        ],
        { root, write: true },
      );
      expect(report.complete).toBe(true);
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\n\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('prefers the rule-defined fix over a recipe that claims the same class', async () => {
    const root = scratch({
      'hash.py': 'import hashlib\n\ndef fingerprint(payload):\n    digest = hashlib.md5(payload).hexdigest()\n    return digest\n',
    });
    try {
      const report = await autofixFindings(
        [
          finding('hash.py', 4, {
            ruleId: 'arniko.weak-crypto.md5',
            cwe: 'CWE-328',
            fix: 'hashlib.blake2b(payload)',
            fixRange: {
              start: { line: 4, column: 13, offset: 55 },
              end: { line: 4, column: 33, offset: 75 },
            },
          }),
        ],
        { root, write: true },
      );
      expect(report.complete).toBe(true);
      expect(report.outcomes[0]?.recipeId).toBe(RULE_DEFINED_FIX_ID);
      expect(readFileSync(join(root, 'hash.py'), 'utf8')).toContain('hashlib.blake2b(payload)');
      expect(readFileSync(join(root, 'hash.py'), 'utf8')).not.toContain('sha256');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('a rule-defined fix that cannot be applied says why', () => {
  it('reports a language the engine cannot re-parse as unsupported', async () => {
    const root = scratch({ 'app.go': 'package main\nfunc main() {}\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.go', 2, {
            fix: 'os.Exit(1)',
            fixRange: {
              start: { line: 2, column: 1, offset: 13 },
              end: { line: 2, column: 13, offset: 25 },
            },
          }),
        ],
        { root },
      );
      expect(report.complete).toBe(false);
      expect(report.outcomes[0]?.status).toBe('unsupported-language');
      expect(report.outcomes[0]?.reason).toContain('no parser reads .go');
      expect(report.gaps).toHaveLength(1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reports a fix with no range as rejected, not as complete', async () => {
    const root = scratch({ 'app.py': 'import sys\nexit(1)\n' });
    try {
      const report = await autofixFindings([finding('app.py', 2, { fix: 'sys.exit(1)' })], { root });
      expect(report.complete).toBe(false);
      expect(report.outcomes[0]?.status).toBe('rejected');
      expect(report.outcomes[0]?.reason).toContain('no range');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reports a range that addresses no text as rejected', async () => {
    const root = scratch({ 'app.py': 'import sys\nexit(1)\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 2, {
            fix: 'sys.exit(1)',
            fixRange: {
              start: { line: 9, column: 1, offset: 900 },
              end: { line: 9, column: 8, offset: 907 },
            },
          }),
        ],
        { root },
      );
      expect(report.complete).toBe(false);
      expect(report.outcomes[0]?.status).toBe('rejected');
      expect(report.outcomes[0]?.reason).toContain('does not address text');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reports a file that does not parse as unparsed and writes nothing', async () => {
    const root = scratch({ 'app.py': 'def broken(:\n    pass\n' });
    try {
      const report = await autofixFindings(
        [
          finding('app.py', 1, {
            fix: 'pass',
            fixRange: {
              start: { line: 1, column: 1, offset: 0 },
              end: { line: 1, column: 5, offset: 4 },
            },
          }),
        ],
        { root, write: true },
      );
      expect(report.complete).toBe(false);
      expect(report.outcomes[0]?.status).toBe('unparsed');
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('def broken(:\n    pass\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
