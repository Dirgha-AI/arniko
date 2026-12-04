/**
 * `arniko export` - a completed scan document to a shareable bundle, headless.
 *
 * The command takes one contract document, the file `arniko scan --format json
 * --output` writes, and produces the ZIP `src/exporters/bundle.ts` defines.
 * Nothing is scanned and nothing is re-derived: the document is validated, then
 * projected. A document that fails the contract produces no file at all.
 *
 * The exit code is the deliverable a pipeline reads. A complete bundle exits 0.
 * A partial one is written and named, because the artifact is honest, but it
 * exits 1: an export that reads as a finished report is the failure this command
 * exists to prevent.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { assertContractDocument, ContractValidationError } from '../contract/validate.js';
import type { ContractDocument } from '../contract/types.js';
import { buildExportBundle, type ExportBundle } from './bundle.js';
import { checkExportBundle } from './bundleCheck.js';
import {
  PostScriptValidationError,
  parsePostScriptDocument,
  type PostScriptDocument,
} from './postScripts.js';

export const EXPORT_USAGE = `Usage: arniko export <scan.json> --out <bundle.zip> [--postscripts <file>] [--check]

Write the export bundle for one completed scan document.

  <scan.json>          a document written by 'arniko scan --format json --output'
  --out, -o <file>     where to write the ZIP (required)
  --postscripts <file> a declarative post-script document (mark, report, poc)
  --check              read the archive back and verify every figure and digest

Post-scripts are data, never code: they can mark a finding verified, refuted or
inconclusive with evidence, and attach report or PoC text. Nothing in the file is
executed. Text is stored as attacker-influenced plain text.

Exit codes: 0 when the bundle is complete and verified, 1 when the input is
invalid, a post-script step failed, or the scan is partial, 2 for a usage error.`;

export interface ExportOptions {
  /** The contract document to read. */
  input: string;
  /** The ZIP to write. */
  out: string;
  /** Re-read the archive and verify its figures and digests. */
  check: boolean;
  /** A declarative post-script document; absent when the export has none. */
  postScripts?: string;
}

export interface ExportArguments extends Partial<ExportOptions> {
  help: boolean;
}

export interface ExportIo {
  out: (line: string) => void;
  err: (line: string) => void;
}

export class ExportUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExportUsageError';
  }
}

/**
 * Parses the command's own arguments.
 *
 * The top-level parser stops at `export` flags (the command is in
 * `SELF_PARSING`), so this is the only place a typo is caught. An unknown flag
 * is a usage error rather than a flag quietly dropped: a dropped `--chek` would
 * skip the check and still exit 0.
 */
export function parseExportArgs(argv: readonly string[]): ExportArguments {
  const result: ExportArguments = { help: false, check: false };
  const positional: string[] = [];

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === undefined) continue;
    if (arg === '--help' || arg === '-h') {
      result.help = true;
      continue;
    }
    if (arg === '--check') {
      result.check = true;
      continue;
    }
    if (arg === '--out' || arg === '-o') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new ExportUsageError(`${arg} needs a file path`);
      }
      result.out = value;
      index += 1;
      continue;
    }
    if (arg.startsWith('--out=')) {
      const value = arg.slice('--out='.length);
      if (value.length === 0) throw new ExportUsageError('--out needs a file path');
      result.out = value;
      continue;
    }
    if (arg === '--postscripts') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new ExportUsageError(`${arg} needs a file path`);
      }
      result.postScripts = value;
      index += 1;
      continue;
    }
    if (arg.startsWith('--postscripts=')) {
      const value = arg.slice('--postscripts='.length);
      if (value.length === 0) throw new ExportUsageError('--postscripts needs a file path');
      result.postScripts = value;
      continue;
    }
    if (arg.startsWith('-')) throw new ExportUsageError(`Unknown option: ${arg}`);
    positional.push(arg);
  }

  if (result.help) return result;
  if (positional.length === 0) throw new ExportUsageError('export needs a scan document');
  if (positional.length > 1) {
    throw new ExportUsageError(`export takes one scan document; it was given ${positional.length}`);
  }
  if (result.out === undefined) throw new ExportUsageError('--out names the bundle to write');

  result.input = positional[0] as string;
  return result;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Writes the bundle and reports whether it may be called complete.
 *
 * Everything here returns a code instead of throwing: the CLI is the last
 * caller, and a stack trace is not a diagnosis. `io` is injected so the tests
 * read the same lines a user sees.
 */
export async function runExport(options: ExportOptions, io: ExportIo): Promise<number> {
  let text: string;
  try {
    text = readFileSync(options.input, 'utf8');
  } catch (error) {
    io.err(`cannot read ${options.input}: ${describe(error)}`);
    return 1;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    io.err(`${options.input} is not JSON: ${describe(error)}`);
    return 1;
  }

  try {
    assertContractDocument(parsed);
  } catch (error) {
    if (error instanceof ContractValidationError) {
      io.err(`${options.input} does not satisfy arniko.findings/2:`);
      for (const issue of error.issues.slice(0, 20)) io.err(`  ${issue}`);
      if (error.issues.length > 20) io.err(`  and ${error.issues.length - 20} more issue(s)`);
    } else {
      io.err(`${options.input} was rejected: ${describe(error)}`);
    }
    io.err('no bundle was written: a consumer cannot parse a document that does not validate.');
    return 1;
  }

  let postScriptDocument: PostScriptDocument | undefined;
  if (options.postScripts !== undefined) {
    let postScriptText: string;
    try {
      postScriptText = readFileSync(options.postScripts, 'utf8');
    } catch (error) {
      io.err(`cannot read ${options.postScripts}: ${describe(error)}`);
      return 1;
    }
    let postScriptRaw: unknown;
    try {
      postScriptRaw = JSON.parse(postScriptText) as unknown;
    } catch (error) {
      io.err(`${options.postScripts} is not JSON: ${describe(error)}`);
      return 1;
    }
    try {
      postScriptDocument = parsePostScriptDocument(postScriptRaw);
    } catch (error) {
      if (error instanceof PostScriptValidationError) {
        io.err(`${options.postScripts} is not a valid post-script document:`);
        for (const issue of error.issues.slice(0, 20)) io.err(`  ${issue}`);
        if (error.issues.length > 20) io.err(`  and ${error.issues.length - 20} more issue(s)`);
      } else {
        io.err(`${options.postScripts} was rejected: ${describe(error)}`);
      }
      io.err('no bundle was written: a post-script step that does not validate must not run.');
      return 1;
    }
  }

  let bundle: ExportBundle;
  try {
    bundle = buildExportBundle(parsed as ContractDocument, postScriptDocument);
  } catch (error) {
    io.err(`cannot build a bundle from ${options.input}: ${describe(error)}`);
    io.err('no bundle was written.');
    return 1;
  }

  try {
    writeFileSync(options.out, bundle.bytes);
  } catch (error) {
    io.err(`cannot write ${options.out}: ${describe(error)}`);
    return 1;
  }

  const reasons = bundle.manifest.partialReasons;
  if (options.check) {
    const verified = await checkExportBundle(options.out, parsed as ContractDocument, postScriptDocument);
    if (!verified.ok) {
      io.err(`check failed: ${options.out} is not internally consistent.`);
      for (const problem of verified.problems) io.err(`  ${problem.code}: ${problem.detail}`);
      io.err('the archive was written but must be treated as unverified.');
      return 1;
    }
    io.out(
      `checked ${options.out}: ${verified.entries.length} entries, ` +
        `${bundle.entries.length} payload digest(s), every figure matches the document and the canonical findings.`,
    );
  }

  if (reasons.length > 0) {
    io.err(
      `exported a partial bundle: ${options.out} (${bundle.summary.scanId}, ` +
        `${bundle.manifest.counts.findings} finding(s)).`,
    );
    for (const reason of reasons) io.err(`  not complete: ${reason}`);
    io.err(
      'exit 1: an export is complete only when the scan, every requested scanner and every post-script step completed.',
    );
    return 1;
  }

  const postScripts =
    bundle.postScripts === undefined
      ? ''
      : `, ${bundle.postScripts.counts.reports} report(s), ${bundle.postScripts.counts.pocs} PoC(s)`;
  io.out(
    `exported ${options.out}: ${bundle.summary.scanId}, ${bundle.manifest.counts.findings} finding(s)` +
      `${postScripts}, ${bundle.manifest.counts.claims} claim(s).`,
  );
  return 0;
}

/** The dispatch entry point `src/cli.ts` calls. */
export async function handleExportCommand(argv: readonly string[]): Promise<number> {
  const io: ExportIo = {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
  };

  let args: ExportArguments;
  try {
    args = parseExportArgs(argv);
  } catch (error) {
    io.err(describe(error));
    io.err(EXPORT_USAGE);
    return 2;
  }

  if (args.help) {
    io.out(EXPORT_USAGE);
    return 0;
  }

  return runExport(
    {
      input: args.input as string,
      out: args.out as string,
      check: args.check === true,
      postScripts: args.postScripts,
    },
    io,
  );
}
