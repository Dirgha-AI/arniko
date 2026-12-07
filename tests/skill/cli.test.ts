/**
 * `arniko skill scan` as a process: the parts a pipeline reads.
 *
 * Spawns the real dispatcher through tsx, like `tests/review/cli.test.ts`, so
 * a verb that is in `src/skill/cli.ts` but not wired into `src/cli.ts` is
 * caught here. Fixtures are built in tmp at runtime: the known-bad patterns
 * are real rules from `rules/secrets/arniko-secrets.yml`
 * (`arniko.secret.private-key-block`, `arniko.secret.github-token`), verified
 * against that pack rather than invented for this test.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function skill(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(
    process.execPath,
    [join(process.cwd(), 'node_modules/tsx/dist/cli.mjs'), 'src/cli.ts', 'skill', ...args],
    { encoding: 'utf8', cwd: process.cwd(), env: { ...process.env, NO_COLOR: '1' } },
  );
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function fixture(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-skill-'));
  worked.push(dir);
  for (const [name, body] of Object.entries(files)) {
    const path = join(dir, name);
    mkdirSync(join(path, '..'), { recursive: true });
    writeFileSync(path, body);
  }
  return dir;
}

function tree(dir: string): string[] {
  const out: string[] = [];
  const visit = (current: string, prefix: string): void => {
    for (const entry of readdirSync(current, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) visit(join(current, entry.name), rel);
      else out.push(rel);
    }
  };
  visit(dir, '');
  return out;
}

const CLEAN_SKILL = '# demo skill\n\nDo the demo thing.\n';
const CLEAN_SCRIPT = '#!/bin/sh\necho hello\n';
// arniko.secret.private-key-block (rules/secrets/arniko-secrets.yml) matches
// the header line itself; no key body is needed for the rule to fire.
const PRIVATE_KEY_LINE = '-----BEGIN RSA PRIVATE KEY-----\n';
// arniko.secret.github-token: gh[pousr]_ plus 36+ token characters.
const GITHUB_TOKEN_LINE = 'token = "ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"\n';

describe('arniko skill scan', () => {
  it('prints scoped help for both the group and the subcommand, exit 0', () => {
    for (const args of [['--help'], ['scan', '--help']]) {
      const result = skill(args);
      expect(result.status).toBe(0);
      expect(result.stdout).toContain('arniko skill scan <path>');
      expect(result.stdout).toContain('EXIT CODES');
      expect(result.stdout).toContain('--json');
    }
  });

  it('exits 0 clean on a benign SKILL.md and bundled script, and writes nothing', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL, 'scripts/run.sh': CLEAN_SCRIPT });
    const before = tree(dir);
    const result = skill(['scan', dir]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('SKILL.md');
    expect(result.stdout).toContain('scripts/run.sh');
    expect(result.stdout).toContain('no findings');
    expect(result.stdout).toContain('verdict: clean');
    expect(tree(dir)).toEqual(before);
  });

  it('exits 1 with findings grouped by severity, rule ids and file:line', () => {
    const dir = fixture({
      'SKILL.md': `# demo skill\n\n${PRIVATE_KEY_LINE}`,
      'scripts/run.py': `#!/usr/bin/env python3\n${GITHUB_TOKEN_LINE}`,
    });
    const result = skill(['scan', dir]);
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('critical (');
    expect(result.stdout).toContain('SKILL.md:3');
    expect(result.stdout).toContain('arniko.secret.private-key-block');
    expect(result.stdout).toContain('scripts/run.py:2');
    expect(result.stdout).toContain('arniko.secret.github-token');
    expect(result.stdout).toContain('verdict: findings');
    // The credential itself never reaches stdout: the message is the rule's
    // description, and evidence is redacted by the scanner before this maps it.
    expect(result.stdout).not.toContain('ghp_A1b2C3d4');
  });

  it('--json emits one object with the verdict shape on a findings run', () => {
    const dir = fixture({ 'SKILL.md': `# demo skill\n\n${PRIVATE_KEY_LINE}` });
    const result = skill(['scan', dir, '--json']);
    expect(result.status).toBe(1);
    const doc = JSON.parse(result.stdout) as {
      path: string;
      verdict: string;
      findings: Array<{ ruleId: string; severity: string; file: string; line: number; message: string }>;
      counts: Record<string, number>;
    };
    expect(doc.path).toBe(dir);
    expect(doc.verdict).toBe('findings');
    expect(doc.findings).toHaveLength(1);
    expect(doc.findings[0]).toMatchObject({
      ruleId: 'arniko.secret.private-key-block',
      severity: 'critical',
      file: 'SKILL.md',
      line: 3,
    });
    expect(typeof doc.findings[0]?.message).toBe('string');
    expect(doc.counts.total).toBe(1);
    expect(doc.counts.critical).toBe(1);
  });

  it('--json emits a clean verdict object', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL });
    const result = skill(['scan', '--json', dir]);
    expect(result.status).toBe(0);
    const doc = JSON.parse(result.stdout) as { verdict: string; findings: unknown[]; counts: { total: number } };
    expect(doc.verdict).toBe('clean');
    expect(doc.findings).toEqual([]);
    expect(doc.counts.total).toBe(0);
  });

  it('exits 2 when SKILL.md is missing, and says so', () => {
    const dir = fixture({ 'scripts/run.sh': CLEAN_SCRIPT });
    const result = skill(['scan', dir]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('SKILL.md');
    expect(result.stdout).toBe('');
  });

  it('exits 2 with a JSON error verdict when the target does not exist', () => {
    const missing = join(tmpdir(), 'arniko-skill-no-such-dir-xyz');
    const result = skill(['scan', missing, '--json']);
    expect(result.status).toBe(2);
    const doc = JSON.parse(result.stdout) as { verdict: string; findings: unknown[] };
    expect(doc.verdict).toBe('error');
    expect(doc.findings).toEqual([]);
  });

  it('exits 2 on usage errors: no path, two paths, unknown flag, unknown subcommand', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL });
    expect(skill(['scan']).status).toBe(2);
    expect(skill(['scan', dir, dir]).status).toBe(2);
    const unknown = skill(['scan', dir, '--formt', 'json']);
    expect(unknown.status).toBe(2);
    expect(unknown.stderr).toContain('--formt');
    expect(skill(['frobnicate', dir]).status).toBe(2);
    expect(skill([]).status).toBe(2);
  });

  it('does not follow a symlink out of the tree', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL });
    const outside = fixture({ 'loot.sh': `#!/bin/sh\n${PRIVATE_KEY_LINE}` });
    let linked = true;
    try {
      symlinkSync(join(outside, 'loot.sh'), join(dir, 'scripts-link.sh'), 'file');
    } catch {
      linked = false;
    }
    if (!linked) return; // this host cannot create file symlinks; nothing to assert
    const result = skill(['scan', dir]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('verdict: clean');
    expect(result.stdout).not.toContain('loot');
  });

  it('does not scan non-script text files beside the scripts', () => {
    const dir = fixture({
      'SKILL.md': CLEAN_SKILL,
      'docs/example.md': `# example\n\n${PRIVATE_KEY_LINE}`,
    });
    const result = skill(['scan', dir]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('verdict: clean');
    expect(result.stdout).not.toContain('example.md');
  });
});
