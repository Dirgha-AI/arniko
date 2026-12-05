/**
 * `arniko doctor` and the colour predicate, pinned.
 *
 * The render snapshot is the human summary the brief asked to freeze: if a
 * future change rewords a check line, this test fails and the diff is the
 * review. Input is an injected probe table, never the host machine, so the
 * snapshot cannot flake on whichever binaries a CI runner happens to hold.
 *
 * The spawn case runs the built binary with piped stdout. Piped output is
 * not a terminal, so it must carry no escape bytes — with or without
 * `NO_COLOR`. Before the colour predicate existed, both cases failed.
 */

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  MIN_NODE_VERSION,
  renderDoctor,
  runDoctor,
  type DoctorDeps,
  type DoctorReport,
} from '../src/cli/doctor.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cliJs = join(repoRoot, 'dist', 'cli.js');

function fakeDeps(overrides: Partial<DoctorDeps> = {}): DoctorDeps {
  return {
    nodeVersion: 'v22.23.5',
    probeVersion: async (binary: string) => {
      if (binary === 'opengrep') return 'opengrep 2.0.0';
      if (binary === 'trivy') return 'Version: 0.58.0';
      return null;
    },
    env: {},
    home: '/home/tester',
    pathExists: (path: string) => path.endsWith('advisories.sqlite'),
    ...overrides,
  };
}

describe('arniko doctor', () => {
  it('renders the human summary byte for byte', () => {
    const report: DoctorReport = {
      schema: 'arniko.doctor/1',
      node: 'v22.23.5',
      ok: false,
      checks: [
        { id: 'node', label: 'Node', status: 'pass', detail: 'v22.23.5 (>= 22.13.0 required)' },
        {
          id: 'trivy',
          label: 'trivy',
          status: 'fail',
          detail: 'trivy not found on PATH (checked `trivy version`)',
          fix: 'install from https://aquasecurity.github.io/trivy/',
        },
      ],
    };
    expect(renderDoctor(report)).toMatchInlineSnapshot(`
      "arniko doctor — node v22.23.5
      ok   Node — v22.23.5 (>= 22.13.0 required)
      FAIL trivy — trivy not found on PATH (checked \`trivy version\`)
           fix: install from https://aquasecurity.github.io/trivy/
      doctor: not ready — 1 check(s) failed; apply the fix lines above"
    `);
  });

  it('passes a machine with new-enough Node, present scanners and a database', async () => {
    const report = await runDoctor(
      fakeDeps({
        probeVersion: async () => '1.0.0',
      }),
    );
    const byId = new Map(report.checks.map((check) => [check.id, check]));
    expect(byId.get('node')?.status).toBe('pass');
    expect(byId.get('opengrep')?.status).toBe('pass');
    expect(byId.get('trufflehog')?.status).toBe('pass');
    expect(byId.get('advisory-db')?.status).toBe('pass');
    expect(report.ok).toBe(true);
  });

  it('fails an old Node and names the download page, not a stack trace', async () => {
    const report = await runDoctor(fakeDeps({ nodeVersion: 'v20.19.0' }));
    const node = report.checks.find((check) => check.id === 'node');
    expect(node?.status).toBe('fail');
    expect(node?.detail).toContain(MIN_NODE_VERSION);
    expect(node?.fix).toContain('nodejs.org');
    expect(report.ok).toBe(false);
  });

  it('names the install command for a missing default scanner', async () => {
    const report = await runDoctor(fakeDeps());
    const trufflehog = report.checks.find((check) => check.id === 'trufflehog');
    expect(trufflehog?.status).toBe('fail');
    expect(trufflehog?.fix).toContain('trufflesecurity/trufflehog');
  });

  it('fails a missing operator rule path and says how to fix it', async () => {
    const report = await runDoctor(
      fakeDeps({ env: { OPENGREP_RULES: '/no/such/rules' }, pathExists: () => false }),
    );
    const rules = report.checks.find((check) => check.id === 'rules');
    expect(rules?.status).toBe('fail');
    expect(rules?.detail).toContain('/no/such/rules');
    expect(rules?.fix).toContain('OPENGREP_RULES');
  });
});

describe('colour predicate (spawned binary, piped stdout)', () => {
  it('emits no escape bytes when piped, with or without NO_COLOR', () => {
    if (!existsSync(cliJs)) return;
    for (const extra of [{}, { NO_COLOR: '1' }]) {
      const result = spawnSync('node', [cliJs, '--help'], {
        encoding: 'utf8',
        env: { ...process.env, ...extra },
      });
      expect(result.status).toBe(0);
      expect(result.stdout).not.toContain('\x1b[');
    }
  });
});
