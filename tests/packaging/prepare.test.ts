/**
 * `scripts/prepare.mjs` and the built tree.
 *
 * `npm pack` on a directory runs the `prepare` lifecycle script through
 * pacote's directory fetcher even when `--ignore-scripts` is passed, so
 * `tests/packaging/data.test.ts` and `tests/dependencies/bundled-snapshot.test.ts`
 * run `prepare` while vitest workers are spawning `dist/cli.js`. A `tsc`
 * rewrite of dist/ under those readers fails them with a half-written module:
 * `dist/iac/parse.js` importing an export a truncated `dist/iac/tfstate.js` no
 * longer has, which exits the CLI with 1. prepare.mjs therefore leaves an
 * already-built tree alone — it builds when dist/ is missing or older than an
 * input, and skips when dist/ is newer than every input.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const prepareScript = join(repoRoot, 'scripts', 'prepare.mjs');
const SENTINEL = '// sentinel: an already-built dist/cli.js\n';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function fixture(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-prepare-'));
  dirs.push(root);
  mkdirSync(join(root, 'scripts'), { recursive: true });
  mkdirSync(join(root, 'src'), { recursive: true });
  mkdirSync(join(root, 'node_modules'), { recursive: true });
  copyFileSync(prepareScript, join(root, 'scripts', 'prepare.mjs'));
  symlinkSync(join(repoRoot, 'node_modules', 'typescript'), join(root, 'node_modules', 'typescript'), 'dir');
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'prepare-fixture', version: '1.0.0', type: 'module' }));
  writeFileSync(
    join(root, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'Node16',
        moduleResolution: 'Node16',
        rootDir: './src',
        outDir: './dist',
        declaration: false,
        skipLibCheck: true,
      },
      include: ['src/**/*'],
    }),
  );
  writeFileSync(join(root, 'src', 'cli.ts'), 'export const marker = "built";\n');
  return root;
}

function runPrepare(root: string): { status: number; stderr: string } {
  const result = spawnSync(process.execPath, [join(root, 'scripts', 'prepare.mjs')], { cwd: root, encoding: 'utf8' });
  if (result.error) throw result.error;
  return { status: result.status ?? 1, stderr: result.stderr ?? '' };
}

function setMtime(path: string, seconds: number): void {
  const time = new Date(seconds * 1000);
  utimesSync(path, time, time);
}

/** Marks the fixture's inputs and dist/cli.js with explicit mtimes. */
function stamp(root: string, inputSeconds: number, distSeconds: number): void {
  for (const path of [join(root, 'scripts', 'prepare.mjs'), join(root, 'tsconfig.json'), join(root, 'package.json'), join(root, 'src'), join(root, 'src', 'cli.ts')]) {
    setMtime(path, inputSeconds);
  }
  for (const path of [join(root, 'dist'), join(root, 'dist', 'cli.js')]) {
    if (existsSync(path)) setMtime(path, distSeconds);
  }
}

describe('scripts/prepare.mjs', () => {
  it('leaves an already-built dist alone when it is newer than every input', () => {
    const root = fixture();
    mkdirSync(join(root, 'dist'), { recursive: true });
    writeFileSync(join(root, 'dist', 'cli.js'), SENTINEL);
    stamp(root, 1_700_000_000, 1_700_000_500);

    const result = runPrepare(root);

    expect(result.status).toBe(0);
    expect(result.stderr).toContain('already built');
    expect(readFileSync(join(root, 'dist', 'cli.js'), 'utf8')).toBe(SENTINEL);
  });

  it('rebuilds when an input is newer than dist', () => {
    const root = fixture();
    mkdirSync(join(root, 'dist'), { recursive: true });
    writeFileSync(join(root, 'dist', 'cli.js'), SENTINEL);
    stamp(root, 1_700_000_500, 1_700_000_000);

    const result = runPrepare(root);

    expect(result.status).toBe(0);
    expect(readFileSync(join(root, 'dist', 'cli.js'), 'utf8')).toContain('marker');
  });

  it('builds when dist is missing, as on a fresh install', () => {
    const root = fixture();

    const result = runPrepare(root);

    expect(result.status).toBe(0);
    expect(existsSync(join(root, 'dist', 'cli.js'))).toBe(true);
    expect(readFileSync(join(root, 'dist', 'cli.js'), 'utf8')).toContain('marker');
  });

  it('skips without a TypeScript toolchain or src, as in a production-only install', () => {
    const root = fixture();
    rmSync(join(root, 'node_modules', 'typescript'), { recursive: true, force: true });

    const result = runPrepare(root);

    expect(result.status).toBe(0);
    expect(result.stderr).toContain('skipping build');
    expect(existsSync(join(root, 'dist'))).toBe(false);
  });
});
