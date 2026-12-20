/**
 * The raw artifacts: one JSON document per case and scanner, beside the
 * scorecard.
 *
 * They are the evidence a scorecard row can be argued with. Each holds the
 * scanner's status, its reason when it did not complete, its findings with the
 * rule and the tree-relative location, and the rule packs it applied. Nothing
 * time-shaped and no absolute path is written, so two runs of the same corpus
 * with the same tools produce the same bytes.
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { ParityRun, RawArtifact } from './types.js';

/** Every artifact of a run, in corpus order then scanner id order. */
export function rawArtifacts(run: ParityRun): RawArtifact[] {
  const artifacts: RawArtifact[] = [];
  for (const entry of run.cases) {
    const byScanner = run.runs.get(entry.label.id) ?? new Map();
    for (const id of [...byScanner.keys()].sort()) {
      const result = byScanner.get(id)!;
      artifacts.push({
        schema: 'arniko.parity-raw/1',
        case: entry.label.id,
        category: entry.label.category,
        scanner: id,
        status: result.status,
        reason: result.reason,
        findings: result.findings,
        rulePacks: result.rulePacks,
      });
    }
  }
  return artifacts;
}

/** The path of one artifact relative to the output directory. */
export function artifactPath(artifact: RawArtifact): string {
  return ['raw', artifact.category, artifact.case, `${artifact.scanner}.json`].join('/');
}

/** Writes every artifact and returns the paths written, relative to `out`. */
export function writeArtifacts(out: string, run: ParityRun): string[] {
  const written: string[] = [];
  for (const artifact of rawArtifacts(run)) {
    const path = artifactPath(artifact);
    const file = join(out, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify(artifact, null, 2)}\n`);
    written.push(path);
  }
  return written;
}
