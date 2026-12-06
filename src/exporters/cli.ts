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
import {
  ATTESTATION_KEY_ENV,
  ATTESTATION_KEY_FILE_ENV,
  AttestationKeyError,
  loadAttestationKey,
  parseAttestationPublicKey,
  type AttestationKey,
} from './attestation.js';
import { buildExportBundle, type ExportBundle } from './bundle.js';
import { checkExportBundle, verifyExportBundle } from './bundleCheck.js';

export const EXPORT_USAGE = `Usage: arniko export <scan.json> --out <bundle.zip> [--check]

Write the export bundle for one completed scan document.

  <scan.json>          a document written by 'arniko scan --format json --output'
  --out, -o <file>     where to write the ZIP (required)
  --check              read the archive back and verify every figure, digest and
                       the attestation signature

The archive always carries attestation.json. Set ${ATTESTATION_KEY_ENV} to a
PEM Ed25519 private key, or ${ATTESTATION_KEY_FILE_ENV} to a file holding
one, to add a detached attestation.sig.json. With no key the bundle is
explicitly unsigned.

Exit codes: 0 when the bundle is complete and verified, 1 when the input is
invalid or the scan is partial, 2 for a usage error.`;

export const VERIFY_BUNDLE_USAGE = `Usage: arniko verify <bundle.zip> [--public-key <key.pem>] [--json]

Verify an export bundle offline: recompute its digest, check every declared
entry, and check the attestation signature when the bundle has one.

  <bundle.zip>          a bundle written by 'arniko export'
  --public-key <file>   pin the Ed25519 public key that must have signed it
  --json                print the verdict as JSON

Exit codes: 0 when the bundle is valid and signed, 3 when it is intact but
unsigned (not verified), 1 when anything does not match, 2 for a usage error.`;

export interface ExportOptions {
  /** The contract document to read. */
  input: string;
  /** The ZIP to write. */
  out: string;
  /** Re-read the archive and verify its figures and digests. */
  check: boolean;
  /**
   * The signing key. `undefined` reads the environment; `null` forces an
   * unsigned bundle. Tests use both.
   */
  key?: AttestationKey | null;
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

  let key: AttestationKey | null;
  try {
    key = options.key === undefined ? loadAttestationKey() : options.key;
  } catch (error) {
    if (error instanceof AttestationKeyError) {
      io.err(`cannot sign the attestation: ${error.message}`);
      io.err('no bundle was written: a configured key never falls back to unsigned.');
      return 1;
    }
    throw error;
  }

  let bundle: ExportBundle;
  try {
    bundle = buildExportBundle(parsed as ContractDocument, { key });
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
    const verified = await checkExportBundle(options.out, parsed as ContractDocument);
    if (!verified.ok) {
      io.err(`check failed: ${options.out} is not internally consistent.`);
      for (const problem of verified.problems) io.err(`  ${problem.code}: ${problem.detail}`);
      io.err('the archive was written but must be treated as unverified.');
      return 1;
    }
    io.out(
      `checked ${options.out}: ${verified.entries.length} entries, ` +
        `${bundle.entries.length} payload digest(s), every figure matches the document and the canonical findings; ` +
        `attestation ${verified.attestationVerification?.status ?? 'unsigned'}.`,
    );
  }

  const attestation = bundle.signature
    ? `signed (ed25519, ${bundle.signature.keyId})`
    : 'unsigned';

  if (reasons.length > 0) {
    io.err(
      `exported a partial bundle: ${options.out} (${bundle.summary.scanId}, ` +
        `${bundle.manifest.counts.findings} finding(s), attestation ${attestation}).`,
    );
    for (const reason of reasons) io.err(`  not complete: ${reason}`);
    io.err('exit 1: an export is complete only when the scan and every requested scanner completed.');
    return 1;
  }

  io.out(
    `exported ${options.out}: ${bundle.summary.scanId}, ${bundle.manifest.counts.findings} finding(s), ` +
      `${bundle.manifest.counts.claims} claim(s), attestation ${attestation}.`,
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
    },
    io,
  );
}

export interface VerifyBundleArguments {
  bundle?: string;
  publicKey?: string;
  json: boolean;
  help: boolean;
}

export class VerifyBundleUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VerifyBundleUsageError';
  }
}

/** Parses `arniko verify <bundle>` without letting a typo become a silent pass. */
export function parseVerifyBundleArgs(argv: readonly string[]): VerifyBundleArguments {
  const result: VerifyBundleArguments = { json: false, help: false };
  const positional: string[] = [];

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === undefined) continue;
    if (arg === '--help' || arg === '-h') {
      result.help = true;
      continue;
    }
    if (arg === '--json') {
      result.json = true;
      continue;
    }
    if (arg === '--public-key') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new VerifyBundleUsageError('--public-key needs a PEM file');
      }
      result.publicKey = value;
      index += 1;
      continue;
    }
    if (arg.startsWith('--public-key=')) {
      const value = arg.slice('--public-key='.length);
      if (value.length === 0) throw new VerifyBundleUsageError('--public-key needs a PEM file');
      result.publicKey = value;
      continue;
    }
    if (arg.startsWith('-')) throw new VerifyBundleUsageError(`Unknown option: ${arg}`);
    positional.push(arg);
  }

  if (result.help) return result;
  if (positional.length === 0) throw new VerifyBundleUsageError('verify needs a bundle to read');
  if (positional.length > 1) {
    throw new VerifyBundleUsageError(`verify takes one bundle; it was given ${positional.length}`);
  }
  result.bundle = positional[0] as string;
  return result;
}

export interface VerifyBundleOptions {
  bundle: string;
  /** A PEM file whose Ed25519 public key must have signed the attestation. */
  publicKey?: string;
  json: boolean;
}

/**
 * The verdict a pipeline reads.
 *
 * 0 is reserved for a signed bundle whose every check passed. An intact but
 * unsigned bundle exits 3: its digest can be recomputed, but nothing attests
 * that the bytes did not change before the archive was handed over.
 */
export async function runVerifyBundle(options: VerifyBundleOptions, io: ExportIo): Promise<number> {
  let publicKey;
  if (options.publicKey !== undefined) {
    let pem: string;
    try {
      pem = readFileSync(options.publicKey, 'utf8');
    } catch (error) {
      io.err(`cannot read ${options.publicKey}: ${describe(error)}`);
      return 2;
    }
    try {
      publicKey = parseAttestationPublicKey(pem, options.publicKey);
    } catch (error) {
      io.err(describe(error));
      return 2;
    }
  }

  const result = await verifyExportBundle(options.bundle, publicKey ? { publicKey } : {});
  if (options.json) {
    io.out(
      JSON.stringify(
        {
          bundle: options.bundle,
          status: result.status,
          ok: result.ok,
          signature: result.attestationVerification?.signature ?? null,
          keySource: result.attestationVerification?.keySource ?? null,
          attestation: result.attestation ?? null,
          problems: result.problems,
        },
        null,
        2,
      ),
    );
  } else if (!result.ok) {
    io.err(`failed: ${options.bundle} does not verify.`);
    for (const problem of result.problems) io.err(`  ${problem.code}: ${problem.detail}`);
    io.err('Nothing was repaired. Compare the bundle with the scan and export it again.');
  } else if (result.status === 'unsigned') {
    io.out(`unsigned: ${options.bundle} is intact but carries no attestation signature.`);
    io.out('Its digest matches, but it is not verified: unsigned is not valid.');
  } else {
    io.out(`valid: ${options.bundle} is signed (ed25519) and every entry matches its digest.`);
    if (result.attestationVerification?.keySource === 'embedded') {
      io.out('The public key travelled with the bundle. Pass --public-key to prove who signed it.');
    }
  }

  if (!result.ok) return 1;
  if (result.status === 'unsigned') return 3;
  return 0;
}

/** The dispatch entry point `src/cli.ts` calls for `arniko verify <bundle>`. */
export async function handleBundleVerify(argv: readonly string[]): Promise<number> {
  const io: ExportIo = {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
  };

  let args: VerifyBundleArguments;
  try {
    args = parseVerifyBundleArgs(argv);
  } catch (error) {
    io.err(describe(error));
    io.err(VERIFY_BUNDLE_USAGE);
    return 2;
  }

  if (args.help) {
    io.out(VERIFY_BUNDLE_USAGE);
    return 0;
  }

  return runVerifyBundle(
    {
      bundle: args.bundle as string,
      ...(args.publicKey ? { publicKey: args.publicKey } : {}),
      json: args.json,
    },
    io,
  );
}
