/**
 * What the engine module refuses to read as an answer.
 *
 * The engine has three ways to produce no findings without having tested
 * anything: it is not installed, it rejected the rule, or it printed a report
 * that does not parse. Every one of them has to arrive as `not-run` with the
 * engine's own words. A bare finding count turns all three into "this rule
 * fired nowhere", which is a wrong diagnosis of a healthy pack and, worse, a
 * rule that was never run reading as a rule that was measured.
 */

import { describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runEngine } from '../../src/rules/engine.js';
import { stubEngine } from './stub-engine.js';

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-engine-tree-'));
  for (const [path, content] of Object.entries(files)) {
    const full = join(root, 'tree', path);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, content);
  }
  return join(root, 'tree');
}

const REQUEST = { packFile: '/pack/rules.yml', timeoutMs: 10_000 };

describe('a run that produced no answer is not a run with no findings', () => {
  it('reports a binary that is not installed, naming what to install', async () => {
    const run = await runEngine({ ...REQUEST, binary: '/nonexistent/opengrep', tree: tree({}) });
    expect(run.status).toBe('not-run');
    expect(run.status === 'not-run' && run.reason).toContain('is not on PATH');
  });

  it('reports a binary that exists and will not answer --version', async () => {
    const stdout = '';
    const { bin } = stubEngine({ stdout, name: 'broken-version', exitCode: 3 });
    const run = await runEngine({ ...REQUEST, binary: bin, tree: tree({ 'vulnerable/a.py': 'open(x)\n' }) });
    expect(run.status).toBe('not-run');
  });

  it('reports a rejected rule with the engine\'s own message, not "fired nowhere"', async () => {
    const { bin } = stubEngine({
      stdout: JSON.stringify({
        version: '2.0.0',
        results: [],
        errors: [
          {
            code: 4,
            level: 'error',
            type: 'InvalidRuleSchemaError',
            rule_id: 'arniko.empty.python',
            message: 'Expected one of `pattern`, `pattern-either` to be present.',
          },
        ],
        paths: { scanned: [] },
      }),
      exitCode: 7,
    });
    const run = await runEngine({ ...REQUEST, binary: bin, tree: tree({}) });
    expect(run.status).toBe('not-run');
    const reason = run.status === 'not-run' ? run.reason : '';
    expect(reason).toContain('rejected the pack');
    expect(reason).toContain('arniko.empty.python');
    expect(reason).toContain('Expected one of');
  });

  it('reports output that does not parse, with the tool\'s own last line', async () => {
    const { bin } = stubEngine({ stdout: 'Traceback (most recent call last): boom', exitCode: 0 });
    const run = await runEngine({ ...REQUEST, binary: bin, tree: tree({}) });
    expect(run.status).toBe('not-run');
    expect(run.status === 'not-run' && run.reason).toContain('without a JSON report');
  });

  it('reports an exit status the tool uses to mean trouble', async () => {
    const { bin } = stubEngine({ exitCode: 5, fireOn: 'none' });
    const run = await runEngine({ ...REQUEST, binary: bin, tree: tree({}) });
    expect(run.status).toBe('not-run');
    expect(run.status === 'not-run' && run.reason).toContain('exited 5');
  });

  it('gives up on a run that does not finish, and says how long it waited', async () => {
    const { bin } = stubEngine({ sleepSeconds: 5 });
    const run = await runEngine({ ...REQUEST, binary: bin, tree: tree({}), timeoutMs: 250 });
    expect(run.status).toBe('not-run');
    expect(run.status === 'not-run' && run.reason).toContain('did not finish within');
  });
});

describe('a run that did answer', () => {
  it('returns the findings and the files it read, both relative to the tree', async () => {
    const { bin } = stubEngine({ rule: 'arniko.path-traversal.python' });
    const run = await runEngine({
      ...REQUEST,
      binary: bin,
      tree: tree({ 'path-traversal/vulnerable/a.py': 'open(x)\n', 'path-traversal/safe/a.py': 'x\n' }),
    });
    expect(run.status).toBe('ok');
    if (run.status !== 'ok') return;
    expect(run.version).toBe('2.0.0');
    expect(run.findings.map((finding) => finding.file)).toEqual(['path-traversal/vulnerable/a.py']);
    expect(run.scanned.sort()).toEqual(['path-traversal/safe/a.py', 'path-traversal/vulnerable/a.py']);
  });

  it('accepts a report that carries warnings, because a warning is not a rejected rule', async () => {
    const { bin } = stubEngine({
      stdout: JSON.stringify({
        version: '2.0.0',
        results: [{ check_id: 'arniko.x.python', path: 'tree/x/vulnerable/a.py' }],
        errors: [{ level: 'warn', message: 'a rule declares an unknown metadata key' }],
        paths: { scanned: ['tree/x/vulnerable/a.py'] },
      }),
    });
    const run = await runEngine({ ...REQUEST, binary: bin, tree: tree({ 'x/vulnerable/a.py': 'x\n' }) });
    expect(run.status).toBe('ok');
    expect(run.status === 'ok' && run.findings).toEqual([{ rule: 'arniko.x.python', file: 'x/vulnerable/a.py' }]);
  });

  it('does not let the environment add rules to the run', async () => {
    const envFile = join(mkdtempSync(join(tmpdir(), 'arniko-engine-env-')), 'env.txt');
    const { bin } = stubEngine({ envFile });
    const previous = { SEMGREP_RULES: process.env['SEMGREP_RULES'], OPENGREP_RULES: process.env['OPENGREP_RULES'] };
    process.env['SEMGREP_RULES'] = 'p/security-audit';
    process.env['OPENGREP_RULES'] = 'p/secrets';
    try {
      await runEngine({ ...REQUEST, binary: bin, tree: tree({ 'x/vulnerable/a.py': 'x\n' }) });
      // The stub writes only the two variables it was asked about, so an empty
      // file is the proof that neither reached the child.
      expect(readFileSync(envFile, 'utf8').trim()).toBe('');
    } finally {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
});
