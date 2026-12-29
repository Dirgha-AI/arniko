/**
 * Rule-defined local fixes: a rule names a replacement, and the engine turns it
 * into a validated edit on the finding's line.
 *
 * The cases that matter are the refusals. A fix that does not change the text,
 * overlaps another fix, breaks the parse, or targets a language with no parser
 * must leave the file byte-identical and say why. A malformed rule document is
 * an error, not a rule that silently does nothing.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  loadRuleFixDocuments,
  parseRuleFixDocument,
  RuleFixError,
  ruleFixesFor,
  type RuleFixFinding,
} from '../../src/autofix/ruleFix.js';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

function workspace(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-rule-fix-'));
  dirs.push(root);
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(join(root, name), content);
  }
  return root;
}

function finding(id: string, rule: string | null, file: string | null, line: number | null, column: number | null = null): RuleFixFinding {
  return { id, rule, location: file === null ? null : { file, line, column } };
}

describe('parsing a rule fix document', () => {
  it('reads fix and fix-regex entries and ignores rules without a fix', () => {
    const rules = parseRuleFixDocument(
      `rules:
  - id: arniko.a
    pattern: foo
  - id: arniko.b
    fix: safe_call()
  - id: arniko.c
    fix-regex:
      regex: "eval\\\\((.+)\\\\)"
      replacement: "ast.literal_eval($1)"
      count: 1
`,
      'rules.yml',
    );
    expect(rules).toEqual([
      { id: 'arniko.b', fix: 'safe_call()' },
      { id: 'arniko.c', fixRegex: { regex: 'eval\\((.+)\\)', replacement: 'ast.literal_eval($1)', count: 1 } },
    ]);
  });

  it('refuses malformed documents and malformed entries', () => {
    const bad: Array<[string, string]> = [
      ['not a mapping', '- one\n- two\n'],
      ['no rules list', 'version: 1\n'],
      ['rule without id', 'rules:\n  - fix: x\n'],
      ['empty fix', 'rules:\n  - id: a\n    fix: ""\n'],
      ['both fix and fix-regex', 'rules:\n  - id: a\n    fix: x\n    fix-regex:\n      regex: a\n      replacement: b\n'],
      ['fix-regex without replacement', 'rules:\n  - id: a\n    fix-regex:\n      regex: a\n'],
      ['fix-regex with invalid regex', 'rules:\n  - id: a\n    fix-regex:\n      regex: "("\n      replacement: b\n'],
      ['fix-regex with bad count', 'rules:\n  - id: a\n    fix-regex:\n      regex: a\n      replacement: b\n      count: 0\n'],
      ['duplicate rule id', 'rules:\n  - id: a\n    fix: x\n  - id: a\n    fix: y\n'],
    ];
    for (const [label, text] of bad) {
      expect(() => parseRuleFixDocument(text, 'rules.yml'), label).toThrow(RuleFixError);
    }
  });

  it('refuses a duplicate rule id across two documents and an unreadable file', () => {
    const root = workspace({
      'a.yml': 'rules:\n  - id: arniko.a\n    fix: x\n',
      'b.yml': 'rules:\n  - id: arniko.a\n    fix: y\n',
    });
    expect(() => loadRuleFixDocuments([join(root, 'a.yml'), join(root, 'b.yml')])).toThrow(/already defined/);
    expect(() => loadRuleFixDocuments([join(root, 'missing.yml')])).toThrow(/could not be read/);
  });
});

describe('computing a rule-defined fix', () => {
  it('replaces the finding line with a literal fix and writes only when asked', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\nprint("done")\n' });
    const rules = [{ id: 'arniko.eval', fix: 'ast.literal_eval(user_input)' }];
    const findings = [finding('f1', 'arniko.eval', 'app.py', 3)];

    const dry = await ruleFixesFor(findings, rules, { root, write: false });
    expect(dry.summary.patched).toBe(1);
    expect(dry.complete).toBe(true);
    expect(dry.edits).toHaveLength(1);
    expect(dry.edits[0]).toMatchObject({
      findingId: 'f1',
      ruleId: 'arniko.eval',
      file: 'app.py',
      insertedContent: 'ast.literal_eval(user_input)',
      deletedRegion: { startLine: 3, startColumn: 1, endLine: 3, endColumn: 17 },
    });
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\neval(user_input)\nprint("done")\n');

    const written = await ruleFixesFor(findings, rules, { root, write: true });
    expect(written.summary.patched).toBe(1);
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nast.literal_eval(user_input)\nprint("done")\n');
  });

  it('applies a fix-regex replacement with a capture group', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [
      { id: 'arniko.eval', fixRegex: { regex: 'eval\\((.+)\\)', replacement: 'ast.literal_eval($1)' } },
    ];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.patched).toBe(1);
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nast.literal_eval(user_input)\n');
  });

  it('declines a fix-regex that does not match the line', async () => {
    const root = workspace({ 'app.py': 'import os\n\nprint("safe")\n' });
    const rules = [{ id: 'arniko.eval', fixRegex: { regex: 'eval\\((.+)\\)', replacement: 'x' } }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.declined).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('did not match');
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nprint("safe")\n');
  });

  it('rejects a no-op fix and leaves the file byte-identical', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'eval(user_input)' }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.rejected).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('would not change');
    expect(report.complete).toBe(false);
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\neval(user_input)\n');
  });

  it('rejects a fix whose patched source does not parse', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'def (' }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.rejected).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('did not parse');
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\neval(user_input)\n');
  });

  it('rejects overlapping fixes in one file and keeps the first', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [
      { id: 'arniko.a', fix: 'first()' },
      { id: 'arniko.b', fix: 'second()' },
    ];
    const findings = [finding('f1', 'arniko.a', 'app.py', 3), finding('f2', 'arniko.b', 'app.py', 3)];
    const report = await ruleFixesFor(findings, rules, { root, write: true });
    expect(report.summary.patched).toBe(1);
    expect(report.summary.rejected).toBe(1);
    expect(report.outcomes.find((outcome) => outcome.findingId === 'f2')?.reason).toContain('overlaps');
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nfirst()\n');
  });

  it('rejects a fix for a language with no parser', async () => {
    const root = workspace({ 'app.go': 'package main\n\nfunc main() {}\n' });
    const rules = [{ id: 'arniko.go', fix: 'safe()' }];
    const report = await ruleFixesFor([finding('f1', 'arniko.go', 'app.go', 3)], rules, { root, write: true });
    expect(report.summary.rejected).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('no parser');
    expect(readFileSync(join(root, 'app.go'), 'utf8')).toBe('package main\n\nfunc main() {}\n');
  });

  it('reports no-rule, not-located and file-unreadable separately', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'safe()' }];
    const report = await ruleFixesFor(
      [
        finding('f1', 'arniko.other', 'app.py', 3),
        finding('f2', 'arniko.eval', null, null),
        finding('f3', 'arniko.eval', 'missing.py', 3),
      ],
      rules,
      { root, write: true },
    );
    expect(report.summary['no-rule']).toBe(1);
    expect(report.summary['not-located']).toBe(1);
    expect(report.summary['file-unreadable']).toBe(1);
    expect(report.complete).toBe(false);
  });

  it('uses UTF-16 columns when the contract records one', async () => {
    const root = workspace({ 'app.py': 'import os\n\nx = "é"; eval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'safe()' }];
    const line = 'x = "é"; eval(user_input)';
    const column = line.indexOf('eval') + 1;
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3, column)], rules, { root, write: true });
    expect(report.summary.patched).toBe(1);
    expect(report.edits[0]?.deletedRegion).toMatchObject({ startLine: 3, startColumn: column, endLine: 3 });
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nx = "é"; safe()\n');
  });

  it('supports $&, $10 fallback and count in fix-regex replacements', async () => {
    const root = workspace({ 'app.py': 'import os\n\nx = eval(a) + eval(b)\n' });
    const rules = [
      { id: 'arniko.eval', fixRegex: { regex: 'eval\\((\\w+)\\)', replacement: 'safe($&, $1, $10)', count: 2 } },
    ];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.patched).toBe(1);
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nx = safe(eval(a), a, a0) + safe(eval(b), b, b0)\n');
  });

  it('replaces only the first match when count is one', async () => {
    const root = workspace({ 'app.py': 'import os\n\nx = eval(a) + eval(b)\n' });
    const rules = [{ id: 'arniko.eval', fixRegex: { regex: 'eval\\((\\w+)\\)', replacement: 'safe($1)', count: 1 } }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.patched).toBe(1);
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nx = safe(a) + eval(b)\n');
  });

  it('rejects a fix-regex that matches but does not change the line', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fixRegex: { regex: 'eval', replacement: 'eval' } }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3)], rules, { root, write: true });
    expect(report.summary.rejected).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('would not change');
  });

  it('records one edit when two findings produce the same fix', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'safe()' }];
    const findings = [finding('f1', 'arniko.eval', 'app.py', 3), finding('f2', 'arniko.eval', 'app.py', 3)];
    const report = await ruleFixesFor(findings, rules, { root, write: true });
    expect(report.summary.patched).toBe(2);
    expect(report.edits).toHaveLength(1);
    expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import os\n\nsafe()\n');
  });

  it('reports a column past the end of the line', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'safe()' }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', 'app.py', 3, 99)], rules, { root, write: true });
    expect(report.summary.declined).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('past the end of line 3');
  });

  it('refuses to write a fix outside the root', async () => {
    const root = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const outside = workspace({ 'app.py': 'import os\n\neval(user_input)\n' });
    const rules = [{ id: 'arniko.eval', fix: 'safe()' }];
    const report = await ruleFixesFor([finding('f1', 'arniko.eval', join(outside, 'app.py'), 3)], rules, { root, write: true });
    expect(report.summary.rejected).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('outside the root');
    expect(readFileSync(join(outside, 'app.py'), 'utf8')).toBe('import os\n\neval(user_input)\n');
  });
});
