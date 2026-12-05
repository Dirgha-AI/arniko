/**
 * Builds dist/ when this checkout is installed as a dependency.
 *
 * `npm install <git-url>` runs `prepare` but not `prepublishOnly`, so a git
 * install would otherwise ship an empty dist/. It skips instead of failing when
 * the TypeScript toolchain or src/ is not present, which is the case for
 * production-only installs such as the Docker deps stage.
 */
import { existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const tsc = resolve(root, 'node_modules/typescript/bin/tsc');

if (!existsSync(tsc) || !existsSync(resolve(root, 'src'))) {
  console.log('arniko: skipping build (no TypeScript toolchain or no src/)');
  process.exit(0);
}

execFileSync(process.execPath, [tsc], { cwd: root, stdio: 'inherit' });
const chmodCli = resolve(root, 'scripts/chmod-cli.mjs');
if (existsSync(chmodCli)) {
  execFileSync(process.execPath, [chmodCli], { cwd: root, stdio: 'inherit' });
}
