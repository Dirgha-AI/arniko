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
// arniko.secret.basic-auth-url-password (severity: medium in the pack): a
// password in a URL authority. Split so this test file is not itself a hit.
const MEDIUM_LINE =
  'url = "https://demo-user:' + 'Xq7mZ2pL9wRt' + '@db.example.com"\n';
// arniko.secret.anthropic-key (severity: high in the pack), the same shape
// tests/secrets/pack.test.ts proves against the pack.
const HIGH_LINE =
  'ANTHROPIC_API_KEY="sk-ant-' + 'api03-aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0fI3lO6rU"\n';

function mediumSkill(): string {
  return fixture({ 'SKILL.md': `# demo skill\n\n${MEDIUM_LINE}` });
}

function highSkill(): string {
  return fixture({
    'SKILL.md': CLEAN_SKILL,
    'scripts/run.py': `#!/usr/bin/env python3\n${HIGH_LINE}`,
  });
}

interface SarifDoc {
  version: string;
  $schema: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version?: string;
        rules: Array<{
          id: string;
          name?: string;
          shortDescription?: { text: string };
          defaultConfiguration?: { level: string };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: string;
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number };
        };
      }>;
      properties?: Record<string, unknown>;
    }>;
    invocations?: Array<{ executionSuccessful: boolean }>;
  }>;
}

function parseSarif(stdout: string): SarifDoc {
  return JSON.parse(stdout) as SarifDoc;
}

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

  it('help documents --fail-on and the threshold fields', () => {
    const result = skill(['scan', '--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--fail-on <severity>');
    expect(result.stdout).toContain('thresholdTripped');
    expect(result.stdout).toContain('failOn');
  });

  it('--fail-on high exits 0 on medium-only findings, still prints them, and does not call them clean', () => {
    const dir = mediumSkill();
    const human = skill(['scan', dir, '--fail-on', 'high']);
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('medium (1)');
    expect(human.stdout).toContain('SKILL.md:3');
    expect(human.stdout).toContain('arniko.secret.basic-auth-url-password');
    expect(human.stdout).toContain('1 finding(s) below fail-on threshold high');
    expect(human.stdout).toContain('verdict: findings');
    expect(human.stdout).not.toContain('verdict: clean');
    expect(human.stdout).not.toContain('Xq7mZ2pL9wRt');

    const json = skill(['scan', dir, '--fail-on', 'high', '--json']);
    expect(json.status).toBe(0);
    const doc = JSON.parse(json.stdout) as {
      verdict: string;
      failOn?: string;
      thresholdTripped?: boolean;
      findings: Array<{ severity: string; ruleId: string }>;
      counts: Record<string, number>;
    };
    // verdict is by presence, not by threshold: findings exist, so it is
    // "findings" even though the exit code is 0.
    expect(doc.verdict).toBe('findings');
    expect(doc.failOn).toBe('high');
    expect(doc.thresholdTripped).toBe(false);
    expect(doc.findings).toHaveLength(1);
    expect(doc.findings[0]).toMatchObject({
      severity: 'medium',
      ruleId: 'arniko.secret.basic-auth-url-password',
    });
    expect(doc.counts.medium).toBe(1);
  });

  it('--fail-on high exits 1 on a high finding and reports thresholdTripped', () => {
    const dir = highSkill();
    const human = skill(['scan', dir, '--fail-on', 'high']);
    expect(human.status).toBe(1);
    expect(human.stdout).toContain('high (1)');
    expect(human.stdout).toContain('arniko.secret.anthropic-key');
    expect(human.stdout).toContain('verdict: findings');
    expect(human.stdout).not.toContain('below fail-on threshold');
    expect(human.stdout).not.toContain('sk-ant-api03');

    const json = skill(['scan', '--json', '--fail-on', 'high', dir]);
    expect(json.status).toBe(1);
    const doc = JSON.parse(json.stdout) as {
      verdict: string;
      failOn?: string;
      thresholdTripped?: boolean;
      findings: Array<{ severity: string }>;
    };
    expect(doc.verdict).toBe('findings');
    expect(doc.failOn).toBe('high');
    expect(doc.thresholdTripped).toBe(true);
    expect(doc.findings[0]?.severity).toBe('high');
  });

  it('--fail-on critical exits 0 on a high-only finding', () => {
    const dir = highSkill();
    const result = skill(['scan', dir, '--fail-on', 'critical', '--json']);
    expect(result.status).toBe(0);
    const doc = JSON.parse(result.stdout) as {
      verdict: string;
      failOn?: string;
      thresholdTripped?: boolean;
      findings: unknown[];
    };
    expect(doc.verdict).toBe('findings');
    expect(doc.failOn).toBe('critical');
    expect(doc.thresholdTripped).toBe(false);
    expect(doc.findings).toHaveLength(1);
  });

  it('an unrecognised or missing --fail-on value exits 2', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL });
    const human = skill(['scan', dir, '--fail-on', 'bogus']);
    expect(human.status).toBe(2);
    expect(human.stderr).toContain('--fail-on bogus');
    expect(human.stdout).toBe('');

    const json = skill(['scan', dir, '--fail-on', 'bogus', '--json']);
    expect(json.status).toBe(2);
    const doc = JSON.parse(json.stdout) as { verdict: string; error?: string };
    expect(doc.verdict).toBe('error');
    expect(doc.error).toContain('bogus');

    const missing = skill(['scan', dir, '--fail-on']);
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain('--fail-on needs a value');
  });

  it('without --fail-on, any finding still fails and JSON carries no threshold fields', () => {
    const dir = mediumSkill();
    const result = skill(['scan', dir, '--json']);
    expect(result.status).toBe(1);
    const doc = JSON.parse(result.stdout) as {
      verdict: string;
      failOn?: string;
      thresholdTripped?: boolean;
      findings: unknown[];
    };
    expect(doc.verdict).toBe('findings');
    expect(doc.findings).toHaveLength(1);
    expect('failOn' in doc).toBe(false);
    expect('thresholdTripped' in doc).toBe(false);
  });

  it('--format sarif emits a clean SARIF log with empty results, exit 0', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL, 'scripts/run.sh': CLEAN_SCRIPT });
    const result = skill(['scan', dir, '--format', 'sarif']);
    expect(result.status).toBe(0);
    const doc = parseSarif(result.stdout);
    expect(doc.version).toBe('2.1.0');
    expect(doc.$schema).toBe(
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    );
    expect(doc.runs).toHaveLength(1);
    const run = doc.runs[0] as SarifDoc['runs'][number];
    expect(run.tool.driver.name).toBe('arniko');
    expect(typeof run.tool.driver.version).toBe('string');
    expect(run.tool.driver.rules).toEqual([]);
    expect(run.results).toEqual([]);
    // Empty results here mean "ran, nothing found", per the house invocation.
    expect(run.invocations).toEqual([{ executionSuccessful: true }]);
  });

  it('--format sarif maps findings to results and rules, severity to level, exit 1', () => {
    const dir = fixture({
      'SKILL.md': `# demo skill\n\n${PRIVATE_KEY_LINE}`,
      'scripts/run.py': `#!/usr/bin/env python3\n${MEDIUM_LINE}`,
    });
    const result = skill(['scan', dir, '--format', 'sarif']);
    expect(result.status).toBe(1);
    const doc = parseSarif(result.stdout);
    const run = doc.runs[0] as SarifDoc['runs'][number];

    // Results keep the findings sort (critical before medium) and carry the
    // rule, the mapped level, the message and the scanned location. The
    // original severity survives the level mapping as arniko/severity.
    expect(run.results).toHaveLength(2);
    expect(run.results[0]).toMatchObject({
      ruleId: 'arniko.secret.private-key-block',
      level: 'error',
      locations: [
        { physicalLocation: { artifactLocation: { uri: 'SKILL.md' }, region: { startLine: 3 } } },
      ],
      properties: { 'arniko/severity': 'critical' },
    });
    expect(run.results[1]).toMatchObject({
      ruleId: 'arniko.secret.basic-auth-url-password',
      level: 'warning',
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: 'scripts/run.py' },
            region: { startLine: 2 },
          },
        },
      ],
      properties: { 'arniko/severity': 'medium' },
    });
    for (const sarifResult of run.results) {
      expect(typeof sarifResult.message.text).toBe('string');
      expect(sarifResult.message.text.length).toBeGreaterThan(0);
    }
    expect(run.results[0]?.message.text).not.toContain('BEGIN');

    // Rules are the unique ruleIds present, sorted by id, with the rule's
    // description as shortDescription and its level as the default.
    expect(run.tool.driver.rules.map((rule) => rule.id)).toEqual([
      'arniko.secret.basic-auth-url-password',
      'arniko.secret.private-key-block',
    ]);
    const [mediumRule, criticalRule] = run.tool.driver.rules;
    expect(mediumRule?.name).toBe('arnikosecretbasicauthurlpassword');
    expect(mediumRule?.defaultConfiguration?.level).toBe('warning');
    expect(typeof mediumRule?.shortDescription?.text).toBe('string');
    expect(criticalRule?.name).toBe('arnikosecretprivatekeyblock');
    expect(criticalRule?.defaultConfiguration?.level).toBe('error');
    expect(typeof criticalRule?.shortDescription?.text).toBe('string');
  });

  it('--fail-on threshold still governs the exit code under --format sarif', () => {
    const medium = skill(['scan', mediumSkill(), '--format', 'sarif', '--fail-on', 'high']);
    expect(medium.status).toBe(0);
    const mediumDoc = parseSarif(medium.stdout);
    expect(mediumDoc.runs[0]?.results).toHaveLength(1);
    expect(mediumDoc.runs[0]?.results[0]?.level).toBe('warning');

    const high = skill(['scan', highSkill(), '--format', 'sarif', '--fail-on', 'high']);
    expect(high.status).toBe(1);
    const highDoc = parseSarif(high.stdout);
    expect(highDoc.runs[0]?.results).toHaveLength(1);
    expect(highDoc.runs[0]?.results[0]).toMatchObject({
      ruleId: 'arniko.secret.anthropic-key',
      level: 'error',
      properties: { 'arniko/severity': 'high' },
    });
  });

  it('--format json prints byte-identical output to --json', () => {
    const dir = fixture({ 'SKILL.md': `# demo skill\n\n${PRIVATE_KEY_LINE}` });
    const asJson = skill(['scan', dir, '--json']);
    const asFormat = skill(['scan', dir, '--format', 'json']);
    expect(asFormat.status).toBe(asJson.status);
    expect(asFormat.stdout).toBe(asJson.stdout);
  });

  it('--format combined with --json is a usage error, exit 2', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL });
    for (const format of ['sarif', 'json']) {
      const result = skill(['scan', dir, '--format', format, '--json']);
      expect(result.status).toBe(2);
      expect(result.stderr).toBe('');
      const doc = JSON.parse(result.stdout) as { verdict: string; error?: string };
      expect(doc.verdict).toBe('error');
      expect(doc.error).toContain('--format and --json cannot be used together');
    }
  });

  it('an unrecognised or missing --format value exits 2', () => {
    const dir = fixture({ 'SKILL.md': CLEAN_SKILL });
    const human = skill(['scan', dir, '--format', 'bogus']);
    expect(human.status).toBe(2);
    expect(human.stderr).toContain('--format bogus');
    expect(human.stdout).toBe('');

    const json = skill(['scan', dir, '--format', 'bogus', '--json']);
    expect(json.status).toBe(2);
    const doc = JSON.parse(json.stdout) as { verdict: string; error?: string };
    expect(doc.verdict).toBe('error');
    expect(doc.error).toContain('bogus');

    const missing = skill(['scan', dir, '--format']);
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain('--format needs a value');

    const empty = skill(['scan', dir, '--format=']);
    expect(empty.status).toBe(2);
    expect(empty.stderr).toContain('--format needs a value');

    // `table` is a format `arniko scan` writes, so the shared parser accepts
    // it; this verb writes only json and sarif and must refuse it itself.
    const table = skill(['scan', dir, '--format', 'table']);
    expect(table.status).toBe(2);
    expect(table.stderr).toContain('--format table');
    expect(table.stdout).toBe('');
  });

  it('an error verdict under --format sarif stays the JSON error object, exit 2', () => {
    const missing = join(tmpdir(), 'arniko-skill-no-such-dir-xyz');
    const result = skill(['scan', missing, '--format', 'sarif']);
    expect(result.status).toBe(2);
    const doc = JSON.parse(result.stdout) as {
      verdict: string;
      findings: unknown[];
      error?: string;
      runs?: unknown;
      $schema?: string;
    };
    // The documented decision: existing JSON error shape, no SARIF log, so an
    // empty/absent SARIF can never be misread as a clean scan.
    expect(doc.verdict).toBe('error');
    expect(doc.findings).toEqual([]);
    expect(doc.error).toContain('no such directory');
    expect('runs' in doc).toBe(false);
    expect('$schema' in doc).toBe(false);
  });

  it('help documents --format sarif and its conflict with --json', () => {
    const result = skill(['scan', '--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--format <json|sarif>');
    expect(result.stdout).toContain('SARIF 2.1.0');
    expect(result.stdout).toContain('cannot be used together');
  });
});
