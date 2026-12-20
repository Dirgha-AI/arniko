/**
 * One parity run: verify the corpus, prepare the advisory database, run every
 * configured scanner over every case, and keep the raw answers.
 *
 * The run keeps going after a scanner fails. A failure is data the scorecard
 * publishes, and stopping would hide the categories that did run; what the gate
 * refuses is a planted issue that nobody detected, however the silence arose.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { updateAdvisoryDatabase } from '../../dependencies/index.js';
import { loadCorpus, type LoadedCorpus } from './corpus.js';
import { createParityScanners } from './scanners.js';
import type { ParityRun, ParityScanner, ScannerRun } from './types.js';

export interface ParityRunOptions {
  /** Corpus root, absolute. */
  corpus: string;
  /** Overrides the real adapters; a test supplies stubs to prove the gate. */
  scanners?: Map<string, ParityScanner>;
  /** Reuses an advisory database instead of building one from the corpus. */
  advisoryDatabase?: string | null;
  onProgress?: (done: number, total: number, label: string) => void;
}

export interface ParityRunOutput {
  corpus: LoadedCorpus;
  run: ParityRun;
}

const SCANNER_FILE = 'parity-advisory.db';

/** Builds the advisory database from the corpus's checked-in OSV fixtures. */
async function buildDatabase(corpus: LoadedCorpus): Promise<{ path: string; ecosystems: Array<{ ecosystem: string; records: number }> }> {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-parity-db-'));
  const output = join(directory, SCANNER_FILE);
  const fromPaths: Record<string, string> = {};
  for (const entry of corpus.cases) {
    for (const [ecosystem, path] of Object.entries(entry.advisories)) fromPaths[ecosystem] = path;
  }
  const summary = await updateAdvisoryDatabase({
    output,
    fromPaths,
    offline: true,
  });
  return {
    path: output,
    ecosystems: summary.ecosystems.map((entry) => ({ ecosystem: entry.ecosystem, records: entry.records })),
  };
}

function aggregateStatus(runs: ScannerRun[]): { status: ScannerRun['status']; reason: string | null } {
  if (runs.some((run) => run.status === 'failed')) {
    return { status: 'failed', reason: runs.find((run) => run.status === 'failed')?.reason ?? null };
  }
  if (runs.some((run) => run.status === 'skipped')) {
    return { status: 'skipped', reason: runs.find((run) => run.status === 'skipped')?.reason ?? null };
  }
  return { status: 'completed', reason: null };
}

export async function runParity(options: ParityRunOptions): Promise<ParityRunOutput> {
  const loaded = loadCorpus(options.corpus);
  if (!loaded.corpus) {
    throw new Error(`the parity corpus has ${loaded.problems.length} problem${loaded.problems.length === 1 ? '' : 's'}:\n${loaded.problems.join('\n')}`);
  }
  const corpus = loaded.corpus;

  let databasePath = options.advisoryDatabase ?? null;
  let database: Array<{ ecosystem: string; records: number }> | null = null;
  let temporaryDirectory: string | null = null;
  // A run that will not ask the dependency matcher anything needs no database,
  // which is also what lets a stub-scanner test stay free of the SQLite path.
  const willRunDependencies = options.scanners ? options.scanners.has('dependencies') : true;
  const needsDatabase = willRunDependencies && corpus.cases.some((entry) => Object.keys(entry.advisories).length > 0);

  try {
    if (needsDatabase && databasePath === null) {
      const built = await buildDatabase(corpus);
      databasePath = built.path;
      database = built.ecosystems;
      temporaryDirectory = join(built.path, '..');
    }
    const scanners = options.scanners ?? createParityScanners({ advisoryDatabase: databasePath });
    const context = { advisoryDatabase: databasePath };

    const runs = new Map<string, Map<string, ScannerRun>>();
    const total = corpus.cases.reduce((sum, entry) => sum + entry.label.scanners.length, 0);
    let done = 0;
    for (const entry of corpus.cases) {
      const byScanner = new Map<string, ScannerRun>();
      for (const id of [...entry.label.scanners].sort()) {
        const scanner = scanners.get(id);
        const result: ScannerRun = scanner
          ? await scanner.run(entry.tree, context)
          : {
              scanner: id,
              status: 'skipped',
              reason: 'scanner not configured for this run',
              findings: [],
              rulePacks: [],
            };
        byScanner.set(id, result);
        done += 1;
        options.onProgress?.(done, total, `${entry.label.category}/${entry.label.id} ${id}`);
      }
      runs.set(entry.label.id, byScanner);
    }

    const statuses = new Map<string, ScannerRun[]>();
    for (const byScanner of runs.values()) {
      for (const [id, result] of byScanner) {
        const list = statuses.get(id) ?? [];
        list.push(result);
        statuses.set(id, list);
      }
    }
    const scannerStatus = new Map([...statuses.entries()].map(([id, results]) => [id, aggregateStatus(results)]));

    return {
      corpus,
      run: { cases: corpus.cases, runs, scannerStatus, database },
    };
  } finally {
    if (temporaryDirectory) rmSync(temporaryDirectory, { recursive: true, force: true });
  }
}
