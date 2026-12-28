/**
 * Builds the compact advisory snapshot that ships with the package
 * (`data/advisories/arniko-advisories.sqlite.gz`).
 *
 * The default install has to answer a dependency question with no setup step
 * and no socket, so a snapshot of the OSV feeds is committed to the repository
 * and unpacked once into `~/.arniko/bundled-advisories.sqlite` on first use.
 * This script is how that file is produced: it runs the same
 * `updateAdvisoryDatabase` build an operator runs, compresses the result with
 * Brotli at the highest quality (about half the size gzip gives on the same
 * file), and prints the size, digest and per-feed counts so a reviewer can see
 * what went into the snapshot.
 *
 * Usage:
 *   pnpm tsx scripts/build-advisory-snapshot.ts
 *   pnpm tsx scripts/build-advisory-snapshot.ts --from npm=/path/to/all.zip --from PyPI=... ...
 *
 * With no `--from`, every feed is fetched from the OSV bucket (the only network
 * step). With `--from`, every ecosystem must be named, so a snapshot can never
 * be built from a partial set of feeds by accident.
 */

import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, constants as zlibConstants } from 'node:zlib';
import { ECOSYSTEMS, isEcosystem, type Ecosystem } from '../src/dependencies/ecosystems.js';
import { BUNDLED_SNAPSHOT_FILE } from '../src/dependencies/database/locate.js';
import { updateAdvisoryDatabase } from '../src/dependencies/database/update.js';

interface SnapshotArgs {
  out: string;
  from: Partial<Record<Ecosystem, string>>;
  offline: boolean;
}

function parseArgs(argv: string[]): SnapshotArgs {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const args: SnapshotArgs = {
    out: join(repoRoot, 'data', 'advisories', BUNDLED_SNAPSHOT_FILE),
    from: {},
    offline: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] as string;
    if (arg === '--out') {
      const value = argv[index + 1];
      if (!value) throw new Error('--out needs a file path');
      args.out = resolve(value);
      index += 1;
    } else if (arg === '--from') {
      const value = argv[index + 1];
      if (!value) throw new Error('--from needs <ecosystem>=<zip|dir>');
      const separator = value.indexOf('=');
      const ecosystem = separator > 0 ? value.slice(0, separator) : '';
      const path = separator > 0 ? value.slice(separator + 1) : '';
      if (!isEcosystem(ecosystem) || path === '') {
        throw new Error(`--from needs <ecosystem>=<zip|dir>, got "${value}" (ecosystems: ${ECOSYSTEMS.join(', ')})`);
      }
      args.from[ecosystem] = resolve(path);
      index += 1;
    } else if (arg === '--offline') {
      args.offline = true;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  const named = Object.keys(args.from).length;
  if (named > 0 && named !== ECOSYSTEMS.length) {
    const missing = ECOSYSTEMS.filter((ecosystem) => args.from[ecosystem] === undefined);
    throw new Error(`--from must name every ecosystem; missing: ${missing.join(', ')}`);
  }
  return args;
}

async function packageVersion(): Promise<string> {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const manifest = JSON.parse(await readFile(join(repoRoot, 'package.json'), 'utf8')) as { version?: string };
  return manifest.version ?? '0.0.0';
}

const args = parseArgs(process.argv.slice(2));
const work = await mkdtemp(join(tmpdir(), 'arniko-snapshot-'));
const database = join(work, 'advisories.sqlite');
try {
  const summary = await updateAdvisoryDatabase({
    output: database,
    ...(Object.keys(args.from).length > 0 ? { fromPaths: args.from } : {}),
    offline: args.offline,
    toolVersion: await packageVersion(),
  });
  const bytes = await readFile(database);
  const compressed = brotliCompressSync(bytes, {
    params: {
      [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
      [zlibConstants.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      [zlibConstants.BROTLI_PARAM_LGWIN]: 24,
    },
  });
  await mkdir(dirname(args.out), { recursive: true });
  await writeFile(args.out, compressed);

  const digest = createHash('sha256').update(compressed).digest('hex');
  console.log(`snapshot: ${args.out}`);
  console.log(`built at: ${summary.builtAt} (schema ${summary.schemaVersion})`);
  console.log(`sqlite: ${(bytes.length / 1024 / 1024).toFixed(1)} MiB, brotli: ${(compressed.length / 1024 / 1024).toFixed(1)} MiB`);
  console.log(`sha256: ${digest}`);
  for (const ecosystem of summary.ecosystems) {
    console.log(
      `  ${ecosystem.ecosystem.padEnd(10)} ${String(ecosystem.advisories).padStart(7)} advisories, ${String(ecosystem.records).padStart(7)} records, ${ecosystem.rejected} rejected, read ${ecosystem.readAt}`,
    );
  }
} finally {
  await rm(work, { recursive: true, force: true });
}
