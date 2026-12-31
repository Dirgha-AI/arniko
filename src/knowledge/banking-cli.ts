/**
 * `arniko banking` — read the banking graph, or join a scan to it.
 *
 * Exit codes follow `arniko verify` and `arniko energy`: 0 when the work is
 * complete, 2 when the graph was unavailable so nothing could be recognised,
 * 1 for a usage or IO error. A run that could not read the graph writes the
 * document that says so and exits 2. It never prints an empty table that reads
 * like a clean scan.
 */

import { existsSync, readFileSync, writeFileSync } from 'fs';
import path from 'node:path';
import { findingsFromScan } from './annotate.js';
import { annotateScan, renderAnnotationText, type BankingAnnotationDocument } from './banking.js';
import { loadCorpus } from './corpus.js';
import { resolveGraphDir } from './graph-location.js';
import { identifyRepository } from './identity.js';
import { BANKING_PROFILE } from './sector.js';

/** Where a caller points Arniko at the banking graph when nothing else says. */
export const BANKING_GRAPH_ENV = BANKING_PROFILE.envVar;

import { parseArgs, type FlagSpec } from '../cli/args.js';

/** Every option `arniko banking` accepts; anything else is refused before work starts. */
const BANKING_OPTIONS: FlagSpec[] = [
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

const USAGE = `arniko banking — annotate a scan with banking domain knowledge

USAGE
  arniko banking annotate --scan <scan.json|-> [--graph <dir>] [--target <dir>]
                          [--repository <owner/name>] [--out <file>] [--format table|json]
  arniko banking records  [--graph <dir>] [--format table|json]

  --scan        A arniko.findings/2 document, or any JSON with a findings array
  --graph       Directory of banking records, one JSON file per repository
                (default: $${BANKING_GRAPH_ENV}, else refused with the reason)
  --target      Checkout whose .git/config names the repository (default: .)
  --repository  Name the record directly when the checkout has no remote
  --out         Write the annotation document to a file instead of stdout

WHAT IT DOES
  Every finding gains the project's role in a bank's estate, the layer it runs
  in, the boundary it sits on, the standards it touches, an impact class from a
  closed set, a confidence derived by a stated rule, the control clauses that
  class points at, and the record fields each of those rests on.

  A repository the graph does not hold is reported as unrecognised with the
  remote that failed to match. No role or class is invented for it.

EXIT CODES
  0  every finding annotated
  2  the graph was unavailable: nothing could be recognised, and the document says why
  1  usage error, unreadable scan, or a scan with no findings array
`;

function readScan(source: string): unknown {
  const text = source === '-' ? readFileSync(0, 'utf8') : readFileSync(source, 'utf8');
  return JSON.parse(text);
}

function writeJson(value: unknown): void {
  writeFileSync(1, `${JSON.stringify(value, null, 2)}\n`);
}

export async function handleBankingCommand(argv: string[]): Promise<number> {
  const { positional, flags, unknown, errors } = parseArgs(argv, BANKING_OPTIONS);
  if (errors.length > 0 || unknown.length > 0) {
    for (const error of errors) process.stderr.write(`arniko banking: ${error}\n`);
    for (const option of unknown) process.stderr.write(`arniko banking: unknown option '${option}'\n`);
    process.stderr.write(`Known options: ${BANKING_OPTIONS.map((option) => `--${option.name}`).join(', ')}\n`);
    return 2;
  }
  const sub = positional[0];

  if (!sub || sub === 'help' || sub === '--help' || bool(flags.help)) {
    process.stdout.write(USAGE);
    return sub ? 0 : 1;
  }

  const located = resolveGraphDir('banking', str(flags.graph), BANKING_GRAPH_ENV, process.env[BANKING_GRAPH_ENV]);
  if (!located.dir) {
    process.stderr.write(`No banking graph: ${located.reason}\n`);
    return 1;
  }
  const graphDir = located.dir;

  if (sub === 'records') {
    const { loaded, corpus, reason, issues } = loadCorpus(graphDir, BANKING_PROFILE);
    if (!loaded || !corpus) {
      process.stderr.write(`Banking graph unavailable at ${graphDir}: ${reason}\n`);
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
    if (str(flags.format) === 'json') {
      writeJson({ digest: corpus.digest, records: rows, issues });
    } else {
      for (const r of rows) {
        process.stdout.write(
          `${r.layer.padEnd(20)} ${r.id.padEnd(40)} ${(r.licence ?? 'unclassified').padEnd(14)} ${r.language.padEnd(12)} ${r.trust_boundary.padEnd(26)} ${r.operator_deployed}\n`,
        );
      }
      process.stdout.write(`\n${rows.length} records, ${corpus.digest}\n`);
      if (issues.length) process.stderr.write(`${issues.length} record(s) failed validation\n`);
    }
    return 0;
  }

  if (sub !== 'annotate') {
    process.stderr.write(`Unknown banking subcommand: ${sub}\n${USAGE}`);
    return 1;
  }

  const scanSource = str(flags.scan);
  if (!scanSource) {
    process.stderr.write('--scan <file|-> is required.\n');
    return 1;
  }

  let findings;
  let scanId: string | null = null;
  try {
    const doc = readScan(scanSource) as Record<string, unknown>;
    findings = findingsFromScan(doc);
    if (doc && typeof doc === 'object' && doc.scan && typeof doc.scan === 'object') {
      const id = (doc.scan as Record<string, unknown>).id;
      if (typeof id === 'string') scanId = id;
    }
  } catch (err) {
    process.stderr.write(
      `Cannot read the scan at ${scanSource}: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return 1;
  }

  const target = path.resolve(str(flags.target) ?? '.');
  if (!existsSync(target)) {
    process.stderr.write(`Target ${target} does not exist.\n`);
    return 1;
  }

  const { loaded, corpus, reason } = loadCorpus(graphDir, BANKING_PROFILE);
  if (!loaded) {
    process.stderr.write(`Banking graph unavailable at ${graphDir}: ${reason}\n`);
  }
  const identity = identifyRepository(corpus, { root: target, explicit: str(flags.repository) });
  if (identity.match === 'none' && identity.reason) {
    process.stderr.write(`Repository not identified: ${identity.reason}\n`);
  }

  const document: BankingAnnotationDocument = annotateScan(findings, corpus, identity, {
    source: graphDir,
    scanId,
    corpusReason: reason,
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
    writeFileSync(1, `${renderAnnotationText(document)}\n`);
  }
  return loaded ? 0 : 2;
}
