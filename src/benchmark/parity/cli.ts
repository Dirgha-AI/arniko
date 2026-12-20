#!/usr/bin/env node
/**
 * The parity benchmark's one command.
 *
 *   pnpm benchmark:parity                 run and write the scorecard
 *   pnpm benchmark:parity --write-manifest  re-pin the corpus after a fixture edit
 *
 * Exit codes: 0 the gate passed, 1 a planted issue was missed (a false clean),
 * 2 the corpus, its manifest or its arguments are unusable.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeArtifacts } from './artifacts.js';
import { writeManifest } from './manifest.js';
import { loadNonCoverage } from './non-coverage.js';
import { renderMarkdown } from './report.js';
import { runParity } from './run.js';
import { scoreRun } from './score.js';

const DEFAULT_CORPUS = fileURLToPath(new URL('../../../benchmark/parity', import.meta.url));

interface Arguments {
  corpus: string;
  out: string;
  writeManifest: boolean;
  quiet: boolean;
  help: boolean;
}

function parseArguments(argv: string[]): Arguments {
  const args: Arguments = {
    corpus: DEFAULT_CORPUS,
    out: join(DEFAULT_CORPUS, 'out'),
    writeManifest: false,
    quiet: false,
    help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]!;
    if (arg === '--corpus') {
      const value = argv[++index];
      if (!value) throw new Error('--corpus needs a directory');
      args.corpus = resolve(value);
    } else if (arg === '--out') {
      const value = argv[++index];
      if (!value) throw new Error('--out needs a directory');
      args.out = resolve(value);
    } else if (arg === '--write-manifest') {
      args.writeManifest = true;
    } else if (arg === '--quiet') {
      args.quiet = true;
    } else if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else {
      throw new Error(`unknown argument '${arg}'`);
    }
  }
  return args;
}

/** The engine's version, read from the package the CLI ships in. */
function engineVersion(): string {
  try {
    const packagePath = fileURLToPath(new URL('../../../package.json', import.meta.url));
    return (JSON.parse(readFileSync(packagePath, 'utf8')) as { version?: string }).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

const USAGE = `usage: parity-benchmark [--corpus <dir>] [--out <dir>] [--write-manifest] [--quiet]

Runs the pinned parity corpus and writes SCORECARD.md, scorecard.json and the
raw per-tool artifacts under --out (default: benchmark/parity/out).
Exit 1 when a planted issue is not detected by any configured scanner.`;

async function main(argv: string[]): Promise<number> {
  const args = parseArguments(argv);
  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (args.writeManifest) {
    const manifest = writeManifest(args.corpus);
    process.stdout.write(`wrote ${join(args.corpus, 'manifest.json')}: ${manifest.files.length} files pinned\n`);
    return 0;
  }

  const { corpus, run } = await runParity({
    corpus: args.corpus,
    ...(args.quiet
      ? {}
      : {
          onProgress: (done: number, total: number, label: string) => {
            process.stderr.write(`[${done}/${total}] ${label}\n`);
          },
        }),
  });

  const scorecard = scoreRun(run, {
    engineVersion: engineVersion(),
    nonCoverage: loadNonCoverage(args.corpus),
    corpus: {
      id: corpus.manifest.corpus,
      version: corpus.manifest.version,
      digest: corpus.digest,
      files: corpus.manifest.files.length,
    },
  });

  mkdirSync(args.out, { recursive: true });
  const artifacts = writeArtifacts(args.out, run);
  writeFileSync(join(args.out, 'scorecard.json'), `${JSON.stringify(scorecard, null, 2)}\n`);
  writeFileSync(join(args.out, 'SCORECARD.md'), `${renderMarkdown(scorecard)}\n`);

  process.stdout.write(
    [
      `parity: ${scorecard.overall.detected}/${scorecard.overall.planted} planted issues detected, ${scorecard.overall.false_positives} false positives on clean controls`,
      `gate: ${scorecard.gate.pass ? 'PASS' : 'FAIL'} (0 false-clean)`,
      `artifacts: ${artifacts.length} raw documents`,
      `scorecard: ${join(args.out, 'SCORECARD.md')}`,
      '',
    ].join('\n'),
  );
  return scorecard.gate.pass ? 0 : 1;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    process.stderr.write(`parity: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
  });
