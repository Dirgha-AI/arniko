/**
 * The docs style checker, one fixture pair per rule.
 *
 * Each rule has a passing page and a failing page under `tests/docs/style/`. The
 * pages are written the way the site's docs are written, not from the checker's
 * own conditions: a page shaped to trip a regex proves the regex runs, not that
 * it judges prose. The failing page holds the defect and nothing else, so a test
 * that sees its own rule fire also proves no other rule fired.
 *
 * The checker runs as a subprocess, because the exit code is part of its
 * contract: 1 on an error, 0 with warnings, 2 when it cannot read a path.
 */

import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '../..');
const SCRIPT = join(ROOT, 'scripts/check-docs-style.mjs');
const FIXTURES = join(ROOT, 'tests/docs/style');

function run(file: string) {
  const result = spawnSync(process.execPath, [SCRIPT, file], { cwd: ROOT, encoding: 'utf8' });
  const output = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  const findings = output
    .split('\n')
    .map((line) => /^[^:]+:\d+\s+(error|warn)\s+(\S+)\s+/.exec(line))
    .filter((match): match is RegExpExecArray => match !== null)
    .map((match) => ({ level: match[1], rule: match[2] }));
  return { status: result.status, output, findings };
}

const CASES = [
  { rule: 'sentence-length', fails: 1 },
  { rule: 'median-length', fails: 1 },
  { rule: 'paragraph-length', fails: 0 },
  { rule: 'banned-phrase', fails: 1 },
  { rule: 'aside-clause', fails: 0 },
  { rule: 'bare-number', fails: 1 },
] as const;

describe('docs style fixtures', () => {
  for (const testCase of CASES) {
    const pass = join(FIXTURES, testCase.rule, 'pass.md');
    const fail = join(FIXTURES, testCase.rule, 'fail.md');

    it(`${testCase.rule}: the passing page passes`, () => {
      const result = run(pass);
      expect(result.findings).toEqual([]);
      expect(result.status).toBe(0);
    });

    it(`${testCase.rule}: the failing page fails`, () => {
      const result = run(fail);
      expect(result.findings.length).toBeGreaterThan(0);
      expect([...new Set(result.findings.map((finding) => finding.rule))]).toEqual([testCase.rule]);
      expect(result.status).toBe(testCase.fails);
    });
  }

  it('measures a wrapped sentence once, not once per line', () => {
    const result = run(join(FIXTURES, 'sentence-length/fail.md'));
    const length = result.findings.find((finding) => finding.rule === 'sentence-length');
    expect(length).toBeDefined();
    expect(result.output).toContain('54 words, ceiling 40');
  });

  it('names the line of the block, not the line of the wrap', () => {
    const result = run(join(FIXTURES, 'sentence-length/fail.md'));
    expect(result.output).toContain('sentence-length/fail.md:3  error  sentence-length');
  });

  it('exits 2 on a path it cannot read', () => {
    expect(run(join(FIXTURES, 'not-a-page.md')).status).toBe(2);
  });

  it('splits a sentence that opens on a lowercase word', () => {
    // The two sentences join into one of 48 words, which is over the ceiling, so a
    // splitter that waits for an uppercase letter reports an error here.
    const result = run(join(FIXTURES, 'sentence-length/lowercase.md'));
    expect(result.findings).toEqual([]);
    expect(result.status).toBe(0);
  });

  it('reports a banned phrase in a table cell and measures no sentence there', () => {
    const result = run(join(FIXTURES, 'banned-phrase/table.md'));
    expect(result.findings).toEqual([{ level: 'error', rule: 'banned-phrase' }]);
    expect(result.status).toBe(1);
  });

  it('covers README.md, docs and website on a bare run', () => {
    const bare = spawnSync(process.execPath, [SCRIPT], { cwd: ROOT, encoding: 'utf8' });
    const claimed = Number(/docs style: (\d+) files/.exec(bare.stdout ?? '')?.[1] ?? -1);
    expect(claimed).toBe(countMarkdown(ROOT));
    expect(claimed).toBeGreaterThan(20);
  });

  it('runs from a copy under another name', () => {
    const directory = mkdtempSync(join(tmpdir(), 'docs-style-'));
    const copy = join(directory, 'a-copy.mjs');
    copyFileSync(SCRIPT, copy);
    const result = spawnSync(process.execPath, [copy, join(FIXTURES, 'sentence-length/fail.md')], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('sentence-length');
  });

  it('skips a path that is not markdown, so a hook can forward every staged file', () => {
    expect(run(join(ROOT, 'package.json')).status).toBe(0);
  });
});

/** Markdown under the three default roots, counted independently of the checker. */
function countMarkdown(root: string): number {
  let total = 0;
  const walk = (path: string) => {
    const stat = statSync(path);
    if (stat.isDirectory()) {
      for (const entry of readdirSync(path)) {
        if (['node_modules', '.git', 'build', '.docusaurus'].includes(entry)) continue;
        walk(join(path, entry));
      }
      return;
    }
    if (/\.mdx?$/.test(path)) total += 1;
  };
  for (const target of ['README.md', 'docs', 'website']) walk(join(root, target));
  return total;
}
