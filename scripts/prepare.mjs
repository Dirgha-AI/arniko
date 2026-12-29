/**
 * Builds dist/ when this checkout is installed as a dependency.
 *
 * `npm install <git-url>` runs `prepare` but not `prepublishOnly`, so a git
 * install would otherwise ship an empty dist/. It skips instead of failing when
 * the TypeScript toolchain or src/ is not present, which is the case for
 * production-only installs such as the Docker deps stage.
 *
 * It also skips when dist/ is already newer than every build input. `npm pack`
 * on a directory runs `prepare` through pacote's directory fetcher even with
 * `--ignore-scripts`, and a `tsc` rewrite of dist/ while other processes read
 * the built CLI — vitest workers spawning `dist/cli.js` beside
 * `tests/packaging/data.test.ts` — fails them with a half-written module. A
 * fresh or stale checkout still builds; a tree that is already built is left
 * alone.
 */
import { existsSync, readdirSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const tsc = resolve(root, 'node_modules/typescript/bin/tsc');

if (!existsSync(tsc) || !existsSync(resolve(root, 'src'))) {
  console.error('arniko: skipping build (no TypeScript toolchain or no src/)');
  process.exit(0);
}

/** Newest modification time under a file or directory tree. */
function newestMtime(path) {
  const stat = statSync(path);
  if (!stat.isDirectory()) return stat.mtimeMs;
  let newest = stat.mtimeMs;
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    newest = Math.max(newest, newestMtime(join(path, entry.name)));
  }
  return newest;
}

const built = resolve(root, 'dist', 'cli.js');
if (existsSync(built)) {
  const inputs = [
    resolve(root, 'src'),
    resolve(root, 'tsconfig.json'),
    resolve(root, 'package.json'),
    fileURLToPath(import.meta.url),
  ].filter((path) => existsSync(path));
  const newestInput = Math.max(...inputs.map(newestMtime));
  if (statSync(built).mtimeMs >= newestInput) {
    console.error('arniko: dist/ is already built; skipping prepare');
    process.exit(0);
  }
}

execFileSync(process.execPath, [tsc], { cwd: root, stdio: 'inherit' });
