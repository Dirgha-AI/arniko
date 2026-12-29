/**
 * `arniko ci --template`: the workflow templates a repository pastes in.
 *
 * The command is the public surface. It prints one template for the provider
 * named, writes it to `--output` when asked, and refuses a name it does not
 * know with the list it does know. The template it prints names a command that
 * exists and a policy `arniko ci` accepts.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { TEMPLATE_NAMES, TemplateError, renderTemplate } from '../../src/ci/templates/index.js';
import { parseFailOn } from '../../src/ci/gate.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-'));

afterAll(() => {
  rmSync(workdir, { recursive: true, force: true });
});

function run(args: string[]) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: workdir,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
  });
  if (result.error) throw result.error;
  if (result.status === 1) console.error('DIAG_EXIT_1', JSON.stringify(args), JSON.stringify(result.stdout ?? ''), JSON.stringify(result.stderr ?? ''));
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

describe('the template registry', () => {
  it('names the GitHub Actions template and the file it belongs in', () => {
    const rendered = renderTemplate('github');
    expect(rendered.name).toBe('github');
    expect(rendered.file).toBe('.github/workflows/arniko.yml');
    expect(rendered.content).toContain('arniko ci');
    expect(rendered.content).toContain('--base origin/${{ github.base_ref }}');
    expect(rendered.content).toContain('fetch-depth: 0');
    expect(rendered.content).toContain('if: always()');
  });

  it('gates on a policy arniko ci accepts and passes the caller policy through', () => {
    const rendered = renderTemplate('github', { failOn: 'reachable:high' });
    expect(rendered.content).toContain('--fail-on reachable:high');
    const spec = /--fail-on (\S+)/.exec(rendered.content)?.[1] ?? '';
    expect(spec.length).toBeGreaterThan(0);
    expect(() => parseFailOn(spec)).not.toThrow();
  });

  it('passes the tools through when given', () => {
    const rendered = renderTemplate('github', { tools: ['opengrep', 'betterleaks'] });
    expect(rendered.content).toContain('--tools opengrep,betterleaks');
  });

  it('refuses a policy arniko ci would refuse', () => {
    expect(() => renderTemplate('github', { failOn: 'critical:high' })).toThrow(/not a finding state/);
  });

  it('refuses a schedule that never fires', () => {
    expect(() => renderTemplate('github', { schedule: '0 0 30 2 *' })).toThrow(/no run in the next 366 days/);
  });

  it('refuses a name it does not know, and lists the names it does', () => {
    expect(() => renderTemplate('github-actions')).toThrow(TemplateError);
    expect(() => renderTemplate('GitHub')).toThrow(/unknown CI template.*github/);
    try {
      renderTemplate('GitHub');
    } catch (error) {
      expect((error as Error).message).toContain(TEMPLATE_NAMES.join(', '));
    }
  });

  it('adds a scheduled job that runs a full head scan of the default branch', () => {
    const scheduled = renderTemplate('github', { schedule: '0 3 * * *' });
    const parsed = parseYaml(scheduled.content) as {
      on: { schedule: Array<{ cron: string }> };
      jobs: { check: { if: string }; scheduled: { if: string; steps: Array<{ run?: string }> } };
    };
    expect(parsed.on.schedule[0]!.cron).toBe('0 3 * * *');
    expect(parsed.jobs.check.if).toBe("github.event_name == 'pull_request'");
    expect(parsed.jobs.scheduled.if).toBe("github.event_name == 'schedule'");
    const run = parsed.jobs.scheduled.steps.find((step) => step.run?.trim().startsWith('arniko ci'))?.run ?? '';
    expect(run).toContain('--base origin/${{ github.event.repository.default_branch }}');
    expect(run).toContain('--head HEAD');
    expect(run).toContain('--scope head');
  });
});

describe('arniko ci --template', () => {
  it('prints the GitHub Actions template and exits 0', () => {
    const result = run(['ci', '--template', 'github']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('name: Arniko');
    expect(result.stdout).toContain('arniko ci');
    expect(result.stderr).toContain('.github/workflows/arniko.yml');
  });

  it('writes the template to --output instead of stdout', () => {
    const out = join(workdir, 'arniko.yml');
    const result = run(['ci', '--template', 'github', '--output', out]);
    expect(result.status).toBe(0);
    expect(result.stdout).toBe('');
    expect(existsSync(out)).toBe(true);
    expect(readFileSync(out, 'utf8')).toContain('arniko ci');
  });

  it('refuses an unknown template name with exit 3 and the list', () => {
    const result = run(['ci', '--template', 'github-actions']);
    expect(result.status).toBe(3);
    expect(result.stdout).toBe('');
    expect(result.stderr).toContain('unknown CI template');
    expect(result.stderr).toContain('github');
  });

  it('refuses --template with no value', () => {
    const result = run(['ci', '--template']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('--template needs');
  });

  it('refuses --base with --template, because a template is not a scan', () => {
    const result = run(['ci', '--template', 'github', '--base', 'origin/main', '--head', 'HEAD']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('--template');
  });

  it('refuses --schedule without --template, because a scan takes its refs from --base and --head', () => {
    const result = run(['ci', '--base', 'origin/main', '--head', 'HEAD', '--schedule', '0 3 * * *']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('--schedule only applies to --template');
  });
});

describe('the scheduled job, run with its own argv', () => {
  let repo: string;
  let bin: string;

  const git = (cwd: string, args: string[]) => {
    const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
    if (result.status !== 0) throw new Error(`git ${args.join(' ')}: ${result.stderr}`);
    return (result.stdout ?? '').trim();
  };

  beforeAll(() => {
    repo = mkdtempSync(join(tmpdir(), 'arniko-sched-repo-'));
    bin = mkdtempSync(join(tmpdir(), 'arniko-sched-bin-'));
    writeFileSync(
      join(bin, 'opengrep'),
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
echo '{"results":[],"errors":[],"paths":{"scanned":["src/a.ts"]}}'
exit 0
`
    );
    chmodSync(join(bin, 'opengrep'), 0o755);
    git(repo, ['init', '-q', '-b', 'main']);
    git(repo, ['config', 'user.email', 'ci@example.invalid']);
    git(repo, ['config', 'user.name', 'CI']);
    mkdirSync(join(repo, 'src'), { recursive: true });
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1;\n');
    git(repo, ['add', '.']);
    git(repo, ['commit', '-qm', 'base']);
    git(repo, ['update-ref', 'refs/remotes/origin/main', git(repo, ['rev-parse', 'HEAD'])]);
  });

  afterAll(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(bin, { recursive: true, force: true });
  });

  it('runs the scheduled job argv against the default branch and writes the three files', () => {
    const scheduled = renderTemplate('github', { schedule: '0 3 * * *', tools: ['opengrep'] });
    const parsed = parseYaml(scheduled.content) as { jobs: { scheduled: { steps: Array<{ run?: string }> } } };
    const run = parsed.jobs.scheduled.steps.find((step) => step.run?.trim().startsWith('arniko ci'))?.run ?? '';
    const argv = run.replace('${{ github.event.repository.default_branch }}', 'main').trim().split(/\s+/).slice(1);
    expect(argv[0]).toBe('ci');
    const result = spawnSync(process.execPath, [cli, ...argv], {
      cwd: repo,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      env: {
        ...process.env,
        PATH: `${bin}:${process.env['PATH'] ?? ''}`,
        ARNIKO_DATABASE_URL: '',
        DATABASE_URL: '',
        ARNIKO_LOG_LEVEL: 'error',
      },
    });
    if (result.error) throw result.error;
    const output = `${result.stdout ?? ''}${result.stderr ?? ''}`;
    expect(output).not.toMatch(/Unknown option/);
    expect(result.status, output).toBe(0);
    for (const file of ['arniko.sarif', 'arniko-ci.json', 'comment.md']) {
      expect(existsSync(join(repo, file)), `${file} was not written:\n${output}`).toBe(true);
    }
  });
});
