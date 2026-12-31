/**
 * `arniko energy annotate` — join a finished scan to the energy graph.
 *
 * Kept out of `src/cli.ts` beyond one dispatch line, so the whole layer can be
 * removed by deleting this directory and that line.
 *
 * Exit codes follow `arniko verify`: 0 when the annotation is complete, 2 when
 * the graph was unavailable so nothing could be recognised, 1 for a usage or IO
 * error. A run that could not read the graph writes the document that says so
 * and exits 2 — it never prints an empty table that reads like a clean scan.
 */

import { existsSync, readFileSync, writeFileSync } from 'fs';
import path from 'node:path';
import {
  annotateScan,
  findingsFromScan,
  renderAnnotationText,
} from './annotate.js';
import { loadCorpus } from './corpus.js';
import { resolveGraphDir } from './graph-location.js';
import { identifyRepository } from './identity.js';
import type { EnergyAnnotationDocument } from './types.js';

/** Where a caller points Arniko at the graph when nothing else says. */
export const ENERGY_GRAPH_ENV = 'ARNIKO_ENERGY_GRAPH';

import { parseArgs, type FlagSpec } from '../cli/args.js';

/** Every option `arniko energy` accepts; anything else is refused before work starts. */
const ENERGY_OPTIONS: FlagSpec[] = [
  { name: 'scan', kind: 'value' },
  { name: 'graph', kind: 'value' },
  { name: 'target', kind: 'value' },
  { name: 'repository', kind: 'value' },
  { name: 'out', kind: 'value' },
  { name: 'format', kind: 'value' },
  { name: 'help', kind: 'boolean' },
];

function str(value: string | boolean | string[] | undefined): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function bool(value: string | boolean | string[] | undefined): boolean {
  return value === true || value === 'true';
}

const USAGE = `arniko energy — annotate a scan with energy domain knowledge

USAGE
  arniko energy annotate --scan <scan.json|-> [--graph <dir>] [--target <dir>]
                         [--repository <owner/name>] [--out <file>] [--format table|json]
  arniko energy records  [--graph <dir>] [--format table|json]

  --scan        A arniko.findings/2 document, or any JSON with a findings array
  --graph       Directory of energy records, one JSON file per repository
                (default: $${ENERGY_GRAPH_ENV}, else refused with the reason)
  --target      Checkout whose .git/config names the repository (default: .)
  --repository  Name the record directly when the checkout has no remote
  --out         Write the annotation document to a file instead of stdout

WHAT IT DOES
  Every finding gains the energy role of the project it was found in, the trust
  boundary that project sits on, the standards it touches, an impact class from
  a closed set, a confidence derived by a stated rule, the controls the class
  points at, and the record fields each of those rests on.

  A repository the graph does not hold is reported as unrecognised with the
  remote that failed to match. No role or class is invented for it.

EXIT CODES
  0  the annotation ran: every finding carries a class or a stated reason
  2  the graph was unavailable: nothing could be recognised, and the document says why
  1  usage error, unreadable scan, or a scan with no findings array
`;

/** Read a scan document from a path or from stdin. */
function readScan(source: string): unknown {
  const text = source === '-' ? readFileSync(0, 'utf8') : readFileSync(source, 'utf8');
  return JSON.parse(text);
}

function writeJson(value: unknown): void {
  writeFileSync(1, `${JSON.stringify(value, null, 2)}\n`);
}

export async function handleEnergyCommand(argv: string[]): Promise<number> {
  const { positional, flags, unknown, errors } = parseArgs(argv, ENERGY_OPTIONS);
  if (errors.length > 0 || unknown.length > 0) {
    for (const error of errors) process.stderr.write(`arniko energy: ${error}\n`);
    for (const option of unknown) process.stderr.write(`arniko energy: unknown option '${option}'\n`);
    process.stderr.write(`Known options: ${ENERGY_OPTIONS.map((option) => `--${option.name}`).join(', ')}\n`);
    return 2;
  }
  const sub = positional[0];

  if (!sub || sub === 'help' || sub === '--help' || bool(flags.help)) {
    process.stdout.write(USAGE);
    return sub ? 0 : 1;
  }

  const located = resolveGraphDir('energy', str(flags.graph), ENERGY_GRAPH_ENV, process.env[ENERGY_GRAPH_ENV]);
  if (!located.dir) {
    process.stderr.write(`No energy graph: ${located.reason}\n`);
    return 1;
  }
  const graphDir = located.dir;

  if (sub === 'records') {
    const { loaded, corpus, reason, issues } = loadCorpus(graphDir);
    if (!loaded || !corpus) {
      process.stderr.write(`Energy graph unavailable at ${graphDir}: ${reason}\n`);
      return 2;
    }
    const rows = [...corpus.records.values()]
      .sort((a, b) => a.layer.localeCompare(b.layer) || a.id.localeCompare(b.id))
      .map((r) => ({
        id: r.id,
        layer: r.layer,
        role: r.role,
        licence: r.licence.spdx,
        language: r.language.value,
        operator_deployed: r.operator_deployed.value,
        trust_boundary: r.trust_boundary.value,
        standards: r.standards.map((s) => s.key),
      }));
    if (str(flags.format) === 'json') writeJson({ digest: corpus.digest, records: rows, issues });
    else {
      for (const r of rows) {
        process.stdout.write(
          `${r.layer.padEnd(22)} ${r.id.padEnd(42)} ${(r.licence ?? 'unclassified').padEnd(14)} ${r.language.padEnd(12)} ${r.operator_deployed}\n`,
        );
      }
      process.stdout.write(`\n${rows.length} records, ${corpus.digest}\n`);
      if (issues.length) process.stderr.write(`${issues.length} record(s) failed validation\n`);
    }
    return 0;
  }

  if (sub !== 'annotate') {
    process.stderr.write(`Unknown energy subcommand: ${sub}\n${USAGE}`);
    return 1;
  }

  const scanSource = str(flags.scan);
  if (!scanSource) {
    process.stderr.write(`--scan <file|-> is required.\n`);
    return 1;
  }
  let findings;
  let scanId: string | null = null;
  try {
    const doc = readScan(scanSource) as Record<string, unknown>;
    findings = findingsFromScan(doc);
    if (doc && typeof doc === 'object' && doc.scan && typeof doc.scan === 'object') {
      const scan = doc.scan as Record<string, unknown>;
      if (typeof scan.id === 'string') scanId = scan.id;
      // A scan that failed carries no findings to annotate, and an empty list
      // from it would read as a clean scan. Refuse it and name the failure.
      if (scan.status === 'failed') {
        const why = typeof scan.error === 'string' && scan.error.length > 0 ? scan.error : 'no error recorded';
        process.stderr.write(
          `The scan at ${scanSource} did not complete: ${why}\n` +
            `Annotating its empty finding list would read as a clean scan.\n`,
        );
        return 1;
      }
    }
  } catch (err) {
    process.stderr.write(`Cannot read the scan at ${scanSource}: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }

  const target = path.resolve(str(flags.target) ?? '.');
  if (!existsSync(target)) {
    process.stderr.write(`Target ${target} does not exist.\n`);
    return 1;
  }

  const { loaded, corpus, reason, rejected } = loadCorpus(graphDir);
  if (!loaded) {
    process.stderr.write(`Energy graph unavailable at ${graphDir}: ${reason}\n`);
  }
  const identity = identifyRepository(corpus, { root: target, explicit: str(flags.repository) });
  if (identity.match === 'none' && identity.reason) {
    process.stderr.write(`Repository not identified: ${identity.reason}\n`);
  }

  const document: EnergyAnnotationDocument = annotateScan(findings, corpus, identity, {
    source: graphDir,
    scanId,
    corpusReason: reason,
    recordsRejected: rejected,
  });

  const out = str(flags.out);
  const json = str(flags.format) === 'json' || out !== undefined;
  if (out) {
    writeFileSync(out, `${JSON.stringify(document, null, 2)}\n`);
    process.stderr.write(`Annotation written to ${out}\n`);
  }
  if (json) {
    if (!out) writeJson(document);
  } else {
    const text = renderAnnotationText(document);
    writeFileSync(1, `${text}\n`);
  }
  return loaded ? 0 : 2;
}
