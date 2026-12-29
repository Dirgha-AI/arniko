import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { renderTemplate } from '../../src/ci/templates/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-bitbucket-'));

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

describe('the Bitbucket Pipelines template', () => {
  const rendered = renderTemplate('bitbucket');

  it('names the file and the pull request pipeline', () => {
    expect(rendered.name).toBe('bitbucket');
    expect(rendered.file).toBe('bitbucket-pipelines.yml');
    expect(rendered.content).toContain('pull-requests:');
    expect(rendered.content).toContain('BITBUCKET_PR_DESTINATION_BRANCH');
    expect(rendered.content).toContain('depth: full');
    expect(rendered.content).toContain('arniko ci');
  });

  it('is valid YAML with the pinned install and the default policy', () => {
    const parsed = parseYaml(rendered.content) as {
      definitions: { steps: Array<{ step: { script: string[]; artifacts?: string[] } }> };
      pipelines: Record<string, unknown>;
    };
    expect(parsed.definitions.steps.length).toBe(1);
    expect(parsed.pipelines['pull-requests']).toBeDefined();
    expect(rendered.content).toContain('3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a');
    expect(rendered.content).toContain('--fail-on exploitable:critical,reachable:critical');
  });

  it('installs and gates in one step, because each step runs in a fresh container', () => {
    const parsed = parseYaml(rendered.content) as {
      definitions: { steps: Array<{ step: { script: string[]; artifacts?: string[] } }> };
    };
    const step = parsed.definitions.steps[0]!.step;
    const script = step.script.join('\n');
    expect(script).toContain('npm install -g');
    expect(script).toContain('arniko ci');
    expect(step.artifacts).toContain('arniko.sarif');
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('bitbucket', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('--fail-on reachable:high --tools opengrep');
  });

  it('refuses a schedule, because the pipeline has no schedule trigger', () => {
    expect(() => renderTemplate('bitbucket', { schedule: '0 3 * * *' })).toThrow(/no schedule trigger/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'bitbucket']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('bitbucket-pipelines.yml');
    expect(ok.stderr).toContain('bitbucket-pipelines.yml');
    const near = run(['ci', '--template', 'bitbucket-pipelines']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
