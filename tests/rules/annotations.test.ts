/**
 * Inline rule tests written as annotations: `ruleid:`, `ok:`, `todoruleid:`, `todook:`
 * annotations and `<name>.fixed.<ext>` expected-output files.
 *
 * The parser is tested on the comment shapes a rule repository uses. The verdict
 * is tested against a stub engine that reports exact lines and fixes, so each
 * state is asserted on purpose. The last block runs the real Opengrep over a
 * pack with a `fix:` and an annotated test file.
 */

import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { parseAnnotations } from '../../src/rules/annotations.js';
import { testPacks } from '../../src/rules/verdict.js';
import { scratchTree } from './stub-engine.js';

const PACK = `# pack: example-annotations
# version: 1.0.0
rules:
  - id: use-sys-exit
    languages: [python]
    message: Use sys.exit over the built-in exit
    pattern: exit($X)
    fix: sys.exit($X)
    severity: MEDIUM
`;

const TEST_FILE = `import sys

# ruleid: use-sys-exit
exit(1)

# ok: use-sys-exit
sys.exit(1)

# todoruleid: use-sys-exit
print("not a call")
`;

const FIXED_FILE = `import sys

# ruleid: use-sys-exit
sys.exit(1)

# ok: use-sys-exit
sys.exit(1)

# todoruleid: use-sys-exit
print("not a call")
`;

interface StubResult {
  rule: string;
  file: string;
  line?: number;
  start?: { line: number; col: number; offset?: number };
  end?: { line: number; col: number; offset?: number };
  fix?: string;
}

/** A stand-in engine that reports the given results with the tree prefix. */
function stubAnnotationEngine(results: StubResult[]): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-annotations-stub-'));
  const bin = join(directory, 'opengrep');
  // The results are written with a placeholder for the tree basename, replaced
  // by the shell at run time so the paths are relative to the engine's cwd.
  const resultsJson = JSON.stringify(
    results.map((result) => ({
      check_id: result.rule,
      path: `__TREE__/${result.file}`,
      start: result.start ?? { line: result.line ?? 1, col: 1 },
      end: result.end ?? { line: result.line ?? 1, col: 1 },
      extra: { ...(result.fix !== undefined ? { fix: result.fix } : {}), metadata: {} },
    })),
  );
  const scanned = JSON.stringify(results.map((result) => `__TREE__/${result.file}`));
  const script = `#!/bin/sh
if [ "$1" = "--version" ]; then printf '2.0.0\\n'; exit 0; fi
target=""
for a in "$@"; do target="$a"; done
base=$(basename "$target")
results=$(printf '%s' '${resultsJson}' | sed "s|__TREE__|$base|g")
scanned=$(printf '%s' '${scanned}' | sed "s|__TREE__|$base|g")
printf '{"version":"2.0.0","results":%s,"errors":[],"paths":{"scanned":%s}}\\n' "$results" "$scanned"
`;
  writeFileSync(bin, script);
  chmodSync(bin, 0o755);
  return bin;
}

describe('parseAnnotations', () => {
  it('reads the four annotation kinds and the line each applies to', () => {
    const annotations = parseAnnotations(
      ['import sys', '# ruleid: use-sys-exit', 'exit(1)', '# ok: use-sys-exit', 'sys.exit(1)', '# todoruleid: a.b', 'x()', '# todook: c.d', 'y()'].join(
        '\n',
      ),
    );
    expect(annotations).toEqual([
      { kind: 'ruleid', ruleId: 'use-sys-exit', line: 3, writtenAt: 2 },
      { kind: 'ok', ruleId: 'use-sys-exit', line: 5, writtenAt: 4 },
      { kind: 'todoruleid', ruleId: 'a.b', line: 7, writtenAt: 6 },
      { kind: 'todook', ruleId: 'c.d', line: 9, writtenAt: 8 },
    ]);
  });

  it('reads a trailing annotation on the code line', () => {
    const annotations = parseAnnotations('eval(x); // ruleid: no-eval\n');
    expect(annotations).toEqual([{ kind: 'ruleid', ruleId: 'no-eval', line: 1, writtenAt: 1 }]);
  });

  it('skips blank lines and other annotation lines before the code', () => {
    const annotations = parseAnnotations('# ruleid: a\n\n# ok: b\ncode()\n');
    expect(annotations.map((annotation) => annotation.line)).toEqual([4, 4]);
  });

  it('ignores comments that are not annotations and code that only looks like a comment', () => {
    expect(parseAnnotations('# this mentions ruleid: but not at the start\nx = 1\n')).toEqual([]);
    expect(parseAnnotations('x--\n# ruleid: a\ny()\n')).toEqual([{ kind: 'ruleid', ruleId: 'a', line: 3, writtenAt: 2 }]);
  });
});

describe('annotation verdicts', () => {
  it('passes a ruleid that fires, an ok that stays silent, and a todo', async () => {
    const root = scratchTree({ 'rules/pack.yml': PACK, 'rules/pack.py': TEST_FILE, 'rules/pack.fixed.py': FIXED_FILE });
    const bin = stubAnnotationEngine([
      {
        rule: 'use-sys-exit',
        file: 'pack.py',
        line: 4,
        start: { line: 4, col: 1, offset: 35 },
        end: { line: 4, col: 8, offset: 42 },
        fix: 'sys.exit(1)',
      },
    ]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    expect(report.problems).toEqual([]);
    const pack = report.packs[0];
    expect(pack?.annotations?.checks.map((check) => check.state)).toEqual(['pass', 'pass', 'todo']);
    expect(pack?.annotations?.fixes).toEqual([
      expect.objectContaining({ state: 'pass', detail: '1 fix produced the expected text' }),
    ]);
    expect(pack?.rules).toEqual([expect.objectContaining({ id: 'use-sys-exit', state: 'pass' })]);
    expect(report.status).toBe('passed');
    expect(report.totals.annotations).toEqual({
      files: 1,
      checks: 3,
      passed: 2,
      failed: 0,
      todo: 1,
      fixes: 1,
      fixesPassed: 1,
    });
  });

  it('fails a ruleid the engine did not fire on, and names the line', async () => {
    const root = scratchTree({ 'rules/pack.yml': PACK, 'rules/pack.py': TEST_FILE });
    const bin = stubAnnotationEngine([]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    const checks = report.packs[0]?.annotations?.checks ?? [];
    const missing = checks.find((check) => check.kind === 'ruleid');
    expect(missing?.state).toBe('missing');
    expect(missing?.detail).toContain('pack.py:4');
    expect(report.status).toBe('failed');
    expect(report.totals.annotations.failed).toBe(1);
  });

  it('fails an ok the engine fired on', async () => {
    const root = scratchTree({ 'rules/pack.yml': PACK, 'rules/pack.py': TEST_FILE });
    const bin = stubAnnotationEngine([{ rule: 'use-sys-exit', file: 'pack.py', line: 7 }]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    const unexpected = report.packs[0]?.annotations?.checks.find((check) => check.kind === 'ok');
    expect(unexpected?.state).toBe('unexpected');
    expect(unexpected?.detail).toContain('pack.py:7');
    expect(report.status).toBe('failed');
  });

  it('fails a fix test whose expected file does not match the applied fix', async () => {
    const root = scratchTree({
      'rules/pack.yml': PACK,
      'rules/pack.py': TEST_FILE,
      'rules/pack.fixed.py': '# nothing was fixed\n',
    });
    const bin = stubAnnotationEngine([
      {
        rule: 'use-sys-exit',
        file: 'pack.py',
        line: 4,
        start: { line: 4, col: 1, offset: 35 },
        end: { line: 4, col: 8, offset: 42 },
        fix: 'sys.exit(1)',
      },
    ]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    const fix = report.packs[0]?.annotations?.fixes[0];
    expect(fix?.state).toBe('mismatch');
    expect(fix?.detail).toContain('line 1');
    expect(report.status).toBe('failed');
  });

  it('reports a fixed file with no fix from the engine as no-fix', async () => {
    const root = scratchTree({ 'rules/pack.yml': PACK, 'rules/pack.py': TEST_FILE, 'rules/pack.fixed.py': FIXED_FILE });
    const bin = stubAnnotationEngine([{ rule: 'use-sys-exit', file: 'pack.py', line: 4 }]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    expect(report.packs[0]?.annotations?.fixes[0]?.state).toBe('no-fix');
    expect(report.status).toBe('failed');
  });

  it('fails an annotation that names a rule the pack does not declare', async () => {
    const root = scratchTree({
      'rules/pack.yml': PACK,
      'rules/pack.py': '# ruleid: not-in-this-pack\nexit(1)\n',
    });
    const bin = stubAnnotationEngine([]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    expect(report.packs[0]?.annotations?.problems[0]).toContain('not-in-this-pack');
    expect(report.status).toBe('failed');
  });

  it('tests a pack that has annotations and no fixture directories', async () => {
    const root = scratchTree({ 'rules/pack.yml': PACK, 'rules/pack.py': TEST_FILE });
    const bin = stubAnnotationEngine([{ rule: 'use-sys-exit', file: 'pack.py', line: 4 }]);
    const report = await testPacks({ root, binary: bin, timeoutMs: 30_000 });
    expect(report.packs[0]?.rules).toEqual([expect.objectContaining({ id: 'use-sys-exit', state: 'pass' })]);
    expect(report.status).toBe('passed');
  });

  it('reads an explicit --annotations directory instead of the files beside the pack', async () => {
    const root = scratchTree({
      'rules/pack.yml': PACK,
      'elsewhere/cases.py': TEST_FILE,
    });
    const bin = stubAnnotationEngine([{ rule: 'use-sys-exit', file: 'cases.py', line: 4 }]);
    const report = await testPacks({
      root,
      binary: bin,
      timeoutMs: 30_000,
      annotations: join(root, 'elsewhere'),
    });
    expect(report.packs[0]?.annotations?.files).toEqual(['elsewhere/cases.py']);
    expect(report.packs[0]?.annotations?.checks.map((check) => check.state)).toEqual(['pass', 'pass', 'todo']);
  });
});

const HAS_OPENGREP = ((): boolean => {
  try {
    return execFileSync('opengrep', ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() !== '';
  } catch {
    return false;
  }
})();

describe.skipIf(!HAS_OPENGREP)('the real engine over an annotated pack', () => {
  it('passes the annotations and matches the fixed file', async () => {
    const root = scratchTree({ 'rules/pack.yml': PACK, 'rules/pack.py': TEST_FILE, 'rules/pack.fixed.py': FIXED_FILE });
    const report = await testPacks({ root, binary: 'opengrep', timeoutMs: 120_000 });
    expect(report.problems).toEqual([]);
    const pack = report.packs[0];
    expect(pack?.engine.status).toBe('ok');
    expect(pack?.annotations?.checks.map((check) => `${check.kind}:${check.state}`)).toEqual([
      'ruleid:pass',
      'ok:pass',
      'todoruleid:todo',
    ]);
    expect(pack?.annotations?.fixes).toEqual([expect.objectContaining({ state: 'pass' })]);
    expect(report.status).toBe('passed');
  }, 180_000);
});
