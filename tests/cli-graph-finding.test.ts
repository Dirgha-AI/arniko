/**
 * A malformed `--finding` must fail the run, not print `[]` and exit 0.
 *
 * The graph CLI already writes `bad --finding "...", expected file:line` to
 * stderr, but then `continue`s and returns success. A pipeline reading the JSON
 * sees an empty result array and a green exit code: the same false clean the
 * `--targt` typo produced in cli-unknown-flags.test.ts. A scanner that did not
 * run a trace is not a trace with nothing in it.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function run(args: string[], cwd: string): Run {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

/** One indexed Express sink, so a well-formed trace has something to find. */
function indexedRepository(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-graph-finding-'));
  dirs.push(root);
  mkdirSync(join(root, 'src'), { recursive: true });
  writeFileSync(
    join(root, 'src', 'app.ts'),
    "import { exec } from 'child_process';\n" +
      "app.get('/search', (req: any, res: any) => {\n" +
      "  exec('grep -R ' + req.query.q + ' /var/data');\n" +
      '});\n'
  );
  const build = run(['graph', 'build', '--target', root, '--full', '--json'], root);
  expect(build.status).toBe(0);
  return root;
}

describe('graph trace with a malformed --finding', () => {
  it('exits non-zero and names the bad spec', () => {
    const root = indexedRepository();
    const result = run(['graph', 'trace', '--finding', 'not-a-location', '--target', root, '--json'], root);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('bad --finding');
    expect(result.stderr).toContain('not-a-location');
  });

  it('still exits zero for a well-formed finding', () => {
    const root = indexedRepository();
    const result = run(['graph', 'trace', '--finding', 'src/app.ts:3', '--target', root, '--json'], root);
    expect(result.status).toBe(0);
    expect(result.stdout.length).toBeGreaterThan(0);
  });
});
