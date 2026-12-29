/**
 * TEMPORARY diagnostic for the node 22 Coverage floor flake.
 *
 * ci-heavy's coverage step fails one of the `tests/ci/templates-*.test.ts`
 * spawns on roughly half of runs: `node dist/cli.js ci --template <name>`
 * exits 1 where 0 or 3 is expected. The other template tests now print the
 * child's args, stdout and stderr as `DIAG_EXIT_1` when that happens; this
 * file spawns the same command repeatedly so one run has many chances to hit
 * the flake and capture the child output. Remove it with the real fix.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-diag-'));

afterAll(() => {
  rmSync(workdir, { recursive: true, force: true });
});

const CASES: Array<{ args: string[]; status: number }> = [
  { args: ['ci', '--template', 'docker'], status: 0 },
  { args: ['ci', '--template', 'direct-docker'], status: 3 },
  { args: ['ci', '--template', 'azure'], status: 0 },
  { args: ['ci', '--template', 'Azure'], status: 3 },
  { args: ['ci', '--template', 'jenkins'], status: 0 },
  { args: ['ci', '--template', 'Jenkins'], status: 3 },
];
const ROUNDS = 20;

it('diagnostic: repeated template CLI spawns report any unexpected exit with the child output', () => {
  const failures: string[] = [];
  let spawns = 0;
  for (let round = 0; round < ROUNDS; round++) {
    for (const item of CASES) {
      const result = spawnSync(process.execPath, [cli, ...item.args], {
        cwd: workdir,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
      });
      spawns++;
      if (result.error) throw result.error;
      if (result.status !== item.status) {
        const line = `DIAG_EXIT_${result.status} signal=${result.signal ?? 'none'} args=${JSON.stringify(item.args)} want=${item.status} stdout=${JSON.stringify((result.stdout ?? '').slice(0, 500))} stderr=${JSON.stringify((result.stderr ?? '').slice(0, 4000))}`;
        console.error(line);
        failures.push(line);
      }
    }
  }
  console.error(`DIAG_TEMPLATE_SPAWNS total=${spawns} failures=${failures.length}`);
  if (failures.length > 0) {
    throw new Error(`${failures.length} of ${spawns} template CLI spawns exited unexpectedly:\n${failures.join('\n')}`);
  }
}, 300_000);
