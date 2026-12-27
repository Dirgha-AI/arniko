/**
 * The scan filters and custom rules through the shipped binary: `--rules`,
 * `--config`, `--exclude`, `--include`, `--severity`, `--exclude-rule`,
 * `.arnikoignore`, and per-command `--help`.
 *
 * A stand-in engine reports three findings with different rules, severities
 * and paths, so each flag's effect is visible in the JSON document the CLI
 * writes.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { fakeOpenGrep, scannerPathEnv } from './support/fake-opengrep.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function runCli(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): CliRun {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  if (result.error) throw result.error;
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

const report = {
  version: '2.0.0',
  results: [
    {
      check_id: 'rule-high',
      path: 'src/app.py',
      start: { line: 1, col: 1 },
      end: { line: 1, col: 2 },
      extra: { severity: 'ERROR', message: 'high finding', lines: 'x', metadata: {} },
    },
    {
      check_id: 'rule-low',
      path: 'src/util.py',
      start: { line: 1, col: 1 },
      end: { line: 1, col: 2 },
      extra: { severity: 'INFO', message: 'low finding', lines: 'y', metadata: {} },
    },
    {
      check_id: 'rule-test',
      path: 'tests/test_app.py',
      start: { line: 1, col: 1 },
      end: { line: 1, col: 2 },
      extra: { severity: 'ERROR', message: 'test finding', lines: 'z', metadata: {} },
    },
  ],
  errors: [],
  paths: { scanned: ['src/app.py', 'src/util.py', 'tests/test_app.py'] },
};

const bin = fakeOpenGrep(report);

function scratchTree(files: Record<string, string> = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-cli-filters-'));
  const defaults: Record<string, string> = {
    'src/app.py': 'print("app")\n',
    'src/util.py': 'print("util")\n',
    'tests/test_app.py': 'print("test")\n',
    'rules/mine.yml': 'rules:\n  - id: rule-high\n    languages: [python]\n    message: high\n    pattern: print(...)\n    severity: ERROR\n',
  };
  for (const [path, content] of Object.entries({ ...defaults, ...files })) {
    const target = join(root, path);
    mkdirSync(target.slice(0, target.lastIndexOf('/')), { recursive: true });
    writeFileSync(target, content);
  }
  return root;
}

function scanJson(root: string, extra: string[] = []): { run: CliRun; findings: Array<{ rule: string; severity: string; location: { file: string } | null }> } {
  const run = runCli(
    ['scan', '--tools', 'opengrep', '--target', root, '--format', 'json', '--no-graph', ...extra],
    root,
    scannerPathEnv(bin)
  );
  let findings: Array<{ rule: string; severity: string; location: { file: string } | null }> = [];
  try {
    const document = JSON.parse(run.stdout) as { findings?: typeof findings };
    findings = document.findings ?? [];
  } catch {
    findings = [];
  }
  return { run, findings };
}

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('custom rules on scan', () => {
  it('runs the rule file named by --rules', () => {
    const root = scratchTree();
    const { run, findings } = scanJson(root, ['--rules', join(root, 'rules/mine.yml')]);
    expect(run.status).toBe(0);
    expect(findings).toHaveLength(3);
  });

  it('runs the rule file named by --config', () => {
    const root = scratchTree();
    const { run, findings } = scanJson(root, ['--config', join(root, 'rules/mine.yml')]);
    expect(run.status).toBe(0);
    expect(findings).toHaveLength(3);
  });

  it('refuses --config together with --rules', () => {
    const root = scratchTree();
    const run = runCli(
      ['scan', '--tools', 'opengrep', '--target', root, '--config', join(root, 'rules/mine.yml'), '--rules', 'arniko-core'],
      root,
      scannerPathEnv(bin)
    );
    expect(run.status).toBe(3);
    expect(run.output).toContain('--config and --rules name two rule selections');
  });
});

describe('finding filters on scan', () => {
  it('drops findings below --severity', () => {
    const root = scratchTree();
    const high = scanJson(root, ['--rules', join(root, 'rules/mine.yml'), '--severity', 'high']);
    expect(high.findings.map((finding) => finding.rule).sort()).toEqual(['rule-high', 'rule-test']);
    const critical = scanJson(root, ['--rules', join(root, 'rules/mine.yml'), '--severity', 'critical']);
    expect(critical.findings).toEqual([]);
    expect(critical.run.output).toContain('Filtered 3 findings by --severity critical');
  });

  it('drops findings from --exclude-rule', () => {
    const root = scratchTree();
    const { findings } = scanJson(root, ['--rules', join(root, 'rules/mine.yml'), '--exclude-rule', 'rule-low']);
    expect(findings.map((finding) => finding.rule).sort()).toEqual(['rule-high', 'rule-test']);
  });

  it('applies --exclude and --include globs', () => {
    const root = scratchTree();
    const excluded = scanJson(root, ['--rules', join(root, 'rules/mine.yml'), '--exclude', 'tests/**']);
    expect(excluded.findings.map((finding) => finding.rule).sort()).toEqual(['rule-high', 'rule-low']);
    const included = scanJson(root, ['--rules', join(root, 'rules/mine.yml'), '--include', 'src/**']);
    expect(included.findings.map((finding) => finding.rule).sort()).toEqual(['rule-high', 'rule-low']);
  });

  it('reads .arnikoignore, including a negated re-include', () => {
    const root = scratchTree({ '.arnikoignore': 'tests/\n' });
    const ignored = scanJson(root, ['--rules', join(root, 'rules/mine.yml')]);
    expect(ignored.findings.map((finding) => finding.rule).sort()).toEqual(['rule-high', 'rule-low']);
    writeFileSync(join(root, '.arnikoignore'), 'tests/\n!tests/test_app.py\n');
    const kept = scanJson(root, ['--rules', join(root, 'rules/mine.yml')]);
    expect(kept.findings.map((finding) => finding.rule).sort()).toEqual(['rule-high', 'rule-low', 'rule-test']);
  });

  it('refuses an unknown severity and an unclosed glob', () => {
    const root = scratchTree();
    const severity = runCli(['scan', '--target', root, '--severity', 'urgent'], root, scannerPathEnv(bin));
    expect(severity.status).toBe(3);
    expect(severity.output).toContain('--severity urgent is not a severity');
    const glob = runCli(['scan', '--target', root, '--exclude', '[unclosed'], root, scannerPathEnv(bin));
    expect(glob.status).toBe(3);
    expect(glob.output).toContain('unclosed');
  });

  it('accepts --jobs, --max-target-bytes and --timeout on scan', () => {
    const root = scratchTree();
    const { run, findings } = scanJson(root, [
      '--rules',
      join(root, 'rules/mine.yml'),
      '--jobs',
      '2',
      '--max-target-bytes',
      '100000',
      '--timeout',
      '30',
    ]);
    expect(run.status).toBe(0);
    expect(findings).toHaveLength(3);
  });

  it('refuses a scan filter on a command that does not scan', () => {
    const root = scratchTree();
    const run = runCli(['sbom', '--target', root, '--rules', 'arniko-core'], root, scannerPathEnv(bin));
    expect(run.status).toBe(3);
    expect(run.output).toContain('--rules only applies to');
  });
});

describe('per-command help', () => {
  it('prints the command its own options instead of the whole CLI help', () => {
    const scan = runCli(['scan', '--help'], repoRoot);
    expect(scan.status).toBe(0);
    expect(scan.stdout).toContain('SCAN OPTIONS');
    expect(scan.stdout).toContain('--rules <ref>');
    expect(scan.stdout).not.toContain('COMMANDS:');
    for (const [command, heading] of [
      ['fix', 'FIX OPTIONS'],
      ['iac', 'IAC OPTIONS'],
      ['pre-commit', 'PRE-COMMIT OPTIONS'],
      ['completion', 'COMPLETION'],
      ['mcp', 'MCP OPTIONS'],
      ['lsp', 'LSP OPTIONS'],
      ['rules', 'RULES OPTIONS'],
      ['ci', 'CI OPTIONS'],
    ] as const) {
      const run = runCli([command, '--help'], repoRoot);
      expect({ command, status: run.status }).toEqual({ command, status: 0 });
      expect({ command, heading: run.stdout.includes(heading) }).toEqual({ command, heading: true });
    }
  });
});
