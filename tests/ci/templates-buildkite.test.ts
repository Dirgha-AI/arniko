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
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-buildkite-'));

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
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

describe('the Buildkite template', () => {
  const rendered = renderTemplate('buildkite');

  it('names the file and the pipeline step', () => {
    expect(rendered.name).toBe('buildkite');
    expect(rendered.file).toBe('.buildkite/pipeline.yml');
    expect(rendered.content).toContain('steps:');
    expect(rendered.content).toContain('BUILDKITE_PULL_REQUEST_BASE_BRANCH');
    expect(rendered.content).toContain('artifact_paths:');
    expect(rendered.content).toContain('arniko ci');
  });

  it('is valid YAML with the pinned install and the default policy', () => {
    const parsed = parseYaml(rendered.content) as { steps: Array<{ command: string[]; artifact_paths: string[] }> };
    expect(parsed.steps.length).toBe(1);
    expect(parsed.steps[0]!.artifact_paths).toContain('arniko.sarif');
    expect(rendered.content).toContain('cf8bcff2c1f5308d0572d23b65915510855ed24301850939a1b0f21858f06f39');
    expect(rendered.content).toContain('--fail-on exploitable:critical,reachable:critical');
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('buildkite', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('--fail-on reachable:high --tools opengrep');
  });

  it('refuses a schedule, because the pipeline has no schedule trigger', () => {
    expect(() => renderTemplate('buildkite', { schedule: '0 3 * * *' })).toThrow(/no schedule trigger/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'buildkite']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('.buildkite/pipeline.yml');
    expect(ok.stderr).toContain('.buildkite/pipeline.yml');
    const near = run(['ci', '--template', 'buildkite-ci']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
