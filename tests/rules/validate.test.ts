/**
 * `arniko rules validate`: the rule-file check that does not need the engine.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { validatePacks } from '../../src/rules/validate.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

const VALID_PACK = `# pack: example
# version: 1.0.0
rules:
  - id: example.one
    languages: [python]
    severity: ERROR
    message: A finding with something to say.
    pattern: eval($X)
`;

const VALID_TAINT = `# pack: example-taint
# version: 1.0.0
rules:
  - id: example.taint
    languages: [python]
    mode: taint
    severity: WARNING
    message: A tainted value reaches a sink.
    pattern-sources:
      - pattern: source()
    pattern-sinks:
      - pattern: sink($X)
`;

function scratch(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-rules-validate-'));
  for (const [path, content] of Object.entries(files)) {
    const target = join(root, path);
    mkdirSync(target.slice(0, target.lastIndexOf('/')), { recursive: true });
    writeFileSync(target, content);
  }
  return root;
}

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string; output: string } {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

beforeAll(() => {
  const probe = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8' });
  if (probe.error) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('validatePacks', () => {
  it('accepts a valid pack and a valid taint rule', () => {
    const root = scratch({ 'rules/one.yml': VALID_PACK, 'rules/two.yml': VALID_TAINT });
    const report = validatePacks({ root });
    expect(report.status).toBe('valid');
    expect(report.totals).toEqual({ packs: 2, rules: 2, problems: 0 });
  });

  it('reports a missing header, a bad version and invalid YAML', () => {
    const root = scratch({
      'rules/no-header.yml': 'rules:\n  - id: a.b\n    languages: [python]\n    severity: ERROR\n    message: x\n    pattern: eval($X)\n',
      'rules/bad-version.yml': '# pack: bad\n# version: one\nrules:\n  - id: a.c\n    languages: [python]\n    severity: ERROR\n    message: x\n    pattern: eval($X)\n',
      'rules/broken.yml': '# pack: broken\n# version: 1.0.0\nrules:\n  - id: [unclosed\n',
    });
    const report = validatePacks({ root });
    expect(report.status).toBe('invalid');
    const problems = report.packs.flatMap((pack) => pack.problems).join('\n');
    expect(problems).toContain("declares version 'one'");
    expect(problems).toContain('is not valid YAML');
    // A plain ruleset with no pack header is valid on its own; the header is
    // what makes a pack citable, not what makes a rule file readable.
    const plain = report.packs.find((pack) => pack.file.endsWith('no-header.yml'));
    expect(plain?.problems).toEqual([]);
    expect(plain?.id).toBe('');
  });

  it('names the rule field that is missing', () => {
    const root = scratch({
      'rules/bad.yml': `# pack: bad
# version: 1.0.0
rules:
  - id: bad.no-languages
    severity: ERROR
    message: A message.
    pattern: eval($X)
  - id: bad.no-message
    languages: [python]
    severity: ERROR
    pattern: eval($X)
  - id: bad.no-pattern
    languages: [python]
    severity: ERROR
    message: A message.
  - id: bad.taint
    languages: [python]
    mode: taint
    severity: WARNING
    message: A taint rule.
    pattern-sources:
      - pattern: source()
  - id: bad.taint-no-mode
    languages: [python]
    severity: WARNING
    message: A taint rule without the mode line.
    pattern-sources:
      - pattern: source()
`,
    });
    const report = validatePacks({ root });
    expect(report.status).toBe('invalid');
    const problems = report.packs[0]?.problems.join('\n') ?? '';
    expect(problems).toContain("bad.no-languages' declares no languages");
    expect(problems).toContain("bad.no-message' has no message");
    expect(problems).toContain("bad.no-pattern' has no pattern");
    expect(problems).toContain("bad.taint' is a taint rule with no pattern-sinks");
    expect(problems).toContain("bad.taint-no-mode' is a taint rule with no pattern-sinks");
  });

  it('accepts a plain rules file with no header when it is named directly', () => {
    const root = scratch({ 'mine.yml': 'rules:\n  - id: a.b\n    languages: [python]\n    severity: ERROR\n    message: x\n    pattern: eval($X)\n' });
    const report = validatePacks({ root, packs: [join(root, 'mine.yml')] });
    expect(report.status).toBe('valid');
    expect(report.packs[0]?.id).toBe('');
  });

  it('reports empty when there is no rule file', () => {
    const root = scratch({ 'README.md': 'nothing here\n' });
    const report = validatePacks({ root });
    expect(report.status).toBe('empty');
    expect(report.totals.packs).toBe(0);
  });
});

describe('arniko rules validate', () => {
  it('exits 0 for the agentic packs and writes JSON', () => {
    const run = runCli(['rules', 'validate', join(repoRoot, 'rules', 'agentic'), '--format', 'json']);
    expect(run.status).toBe(0);
    const report = JSON.parse(run.stdout) as { schema: string; status: string; totals: { rules: number } };
    expect(report.schema).toBe('arniko.rules-validate/1');
    expect(report.status).toBe('valid');
    expect(report.totals.rules).toBe(14);
  }, 120_000);

  it('exits 1 for an invalid rule file and names the problem', () => {
    const root = scratch({
      'rules/bad.yml': '# pack: bad\n# version: 1.0.0\nrules:\n  - id: bad.one\n    languages: [python]\n    severity: ERROR\n    pattern: eval($X)\n',
    });
    const run = runCli(['rules', 'validate', root]);
    expect(run.status).toBe(1);
    expect(run.stdout).toContain("bad.one' has no message");
  }, 120_000);

  it('exits 2 when there is nothing to validate', () => {
    const root = scratch({ 'README.md': 'nothing\n' });
    const run = runCli(['rules', 'validate', root]);
    expect(run.status).toBe(2);
    expect(run.stdout).toContain('No rule file was found');
  }, 120_000);
});
