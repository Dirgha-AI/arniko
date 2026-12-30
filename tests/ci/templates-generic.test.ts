import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { renderTemplate } from '../../src/ci/templates/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-generic-'));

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

describe('the generic CI provider template', () => {
  const rendered = renderTemplate('generic');

  it('names the portable shell file and installs the pinned tarball', () => {
    expect(rendered.name).toBe('generic');
    expect(rendered.file).toBe('arniko-ci-generic.sh');
    expect(rendered.content).toContain('dirgha-arniko-0.3.1.tgz');
    expect(rendered.content).toContain('3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a');
    expect(rendered.content).toContain('sha256sum -c -');
    expect(rendered.content).toContain('npm install -g');
    expect(rendered.content).toContain('arniko ci');
  });

  it('names the boundary: plain shell, no provider syntax, base ref from ARNIKO_BASE', () => {
    expect(rendered.content).toContain('self-hosted runner');
    expect(rendered.content).toContain('stay outside Arniko');
    expect(rendered.content).toContain('ARNIKO_BASE:-origin/main');
    expect(rendered.content).not.toContain('github.');
    expect(rendered.content).not.toContain('gitlab');
  });

  it('checks the platform and git dependencies at the target version', () => {
    expect(rendered.content).toContain('22.13.0');
    expect(rendered.content).toContain('process.versions.node');
    expect(rendered.content).toContain('command -v node');
    expect(rendered.content).toContain('command -v npm');
    expect(rendered.content).toContain('command -v git');
  });

  it('is a valid shell script', () => {
    const path = join(workdir, 'generic.sh');
    writeFileSync(path, rendered.content);
    const check = spawnSync('sh', ['-n', path], { encoding: 'utf8' });
    expect(check.status, check.stderr).toBe(0);
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('generic', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('--fail-on reachable:high --tools opengrep');
  });

  it('refuses a schedule, because the adapter has no schedule trigger', () => {
    expect(() => renderTemplate('generic', { schedule: '0 3 * * *' })).toThrow(/no schedule trigger/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'generic']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('arniko ci');
    expect(ok.stderr).toContain('arniko-ci-generic.sh');
    const near = run(['ci', '--template', 'generic-ci']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
