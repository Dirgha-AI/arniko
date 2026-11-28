/**
 * Running the analysis, and reading its result.
 *
 * An editor asks Arniko the same question a pipeline does, so it runs the same
 * command: `arniko scan --format json --output <file>`. The document that comes
 * back is the contract document, and everything the editor shows is a projection
 * of it. There is no second scan path in this module.
 *
 * The point of the file is the contract document's four ways of not existing.
 * The command may be absent, so it never ran. It may run and write nothing. It
 * may write a file that does not parse. It may write a document that parses and
 * is not ours. A surface that read any of those as "the scan found nothing" is
 * the false-clean defect this repository has shipped five times, and an editor
 * is the worst place for it: no denominator is printed beside a gutter icon.
 * `readAnalysisDocument` therefore names each case and refuses the rest.
 *
 * The scan's own exit code is deliberately not the signal. `arniko scan` writes
 * the document and exits 1 when no scanner completed (measured: `--tools
 * opengrep` on a machine without opengrep), because the document is still the
 * honest report: `scan.status` is `failed` and `scan.error` names the cause. The
 * coverage rules in `diagnostics.ts` decide what that means for the editor, and
 * they are the same rules the CLI prints.
 */

import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONTRACT_SCHEMA_URI, CONTRACT_VERSION, type ContractDocument } from '../contract/types.js';

/** Why an analysis produced no document. Finite, so the editor can branch on it. */
export const ANALYSIS_FAILURES = [
  /** The command is not on this machine. */
  'command_missing',
  /** It ran past the wall clock and was killed. */
  'timed_out',
  /** It died on a signal. */
  'crashed',
  /** It exited and wrote no document. */
  'no_document',
  /** It wrote a zero-byte document. */
  'empty_document',
  /** The document is not JSON. */
  'unparseable_document',
  /** The document names a different contract. */
  'wrong_contract',
  /** The document is JSON and not a findings document. */
  'not_structured',
  /** The workspace folder is gone. A scan of a path that does not exist is not
   *  a scan that found nothing, and the reason says which path. */
  'workspace_missing',
] as const;
export type AnalysisFailureKind = (typeof ANALYSIS_FAILURES)[number];

export interface AnalysisFailure {
  kind: AnalysisFailureKind;
  /** One sentence naming what happened. Never empty, never a bare error class. */
  reason: string;
  /** The process exit code, when there was one. */
  exitCode: number | null;
  /** The last lines the command wrote to stderr, bounded. Empty when it wrote none. */
  stderr: string;
}

export interface AnalysisSuccess {
  ok: true;
  document: ContractDocument;
  /** ISO 8601. When this server started the run, not when the CLI finished. */
  startedAt: string;
  /** ISO 8601. */
  finishedAt: string;
  exitCode: number | null;
  /** The last lines of stderr, kept so a degraded run can be explained. Bounded. */
  stderr: string;
}

export type AnalysisOutcome = AnalysisSuccess | { ok: false; failure: AnalysisFailure };

export interface AnalysisRequest {
  /** Absolute path of the workspace root. */
  root: string;
  /** The command and its leading arguments, e.g. `['arniko']`. */
  command: readonly string[];
  /** Extra `arniko scan` arguments, from the editor's settings. */
  args: readonly string[];
  timeoutMs: number;
}

/** What the server calls. Injectable so the protocol can be tested without a scan. */
export type Analyzer = (request: AnalysisRequest) => Promise<AnalysisOutcome>;

const STDERR_LIMIT = 8 * 1024;

function tail(text: string, limit = STDERR_LIMIT): string {
  const trimmed = text.trim();
  return trimmed.length <= limit ? trimmed : trimmed.slice(trimmed.length - limit);
}

/**
 * The first one-line explanation the command gave, for a message in an editor.
 *
 * A stack trace in a diagnostic is noise; the sentence that names the cause is
 * the part a person can act on. Falls back to the last line, then to nothing.
 */
export function explainFailure(failure: AnalysisFailure): string {
  const lines = failure.stderr
    .split('\n')
    .map((line) => line.replace(/\u001b\[[0-9;]*m/g, '').trim())
    .filter((line) => line.length > 0);
  return lines[0] ?? failure.reason;
}

/**
 * Reads a document the scan wrote, or names why it cannot.
 *
 * Every refusal here is a case the caller must not treat as an empty findings
 * list. A JSON object with `findings: []` and no `coverage` is not a scan that
 * found nothing; it is not a scan document at all.
 */
export function readAnalysisDocument(text: string): AnalysisOutcome {
  const refusal = (kind: AnalysisFailureKind, reason: string): AnalysisOutcome => ({
    ok: false,
    failure: { kind, reason, exitCode: null, stderr: '' },
  });

  if (text.trim().length === 0) {
    return refusal('empty_document', 'the scan wrote an empty document, so nothing was reported');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return refusal('unparseable_document', `the scan wrote a document that is not JSON: ${detail}`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return refusal('not_structured', 'the scan wrote JSON that is not an object, so there is no document to read');
  }

  const candidate = parsed as Partial<ContractDocument> & Record<string, unknown>;
  if (candidate['$schema'] !== CONTRACT_SCHEMA_URI || candidate['schema'] !== CONTRACT_VERSION) {
    return refusal(
      'wrong_contract',
      `the document declares '${String(candidate['schema'] ?? 'no contract')}', and this server reads '${CONTRACT_VERSION}'`,
    );
  }

  const missing = requiredFieldsMissing(candidate);
  if (missing.length > 0) {
    return refusal('not_structured', `the document has no usable ${missing.join(', ')}`);
  }

  return {
    ok: true,
    document: candidate as unknown as ContractDocument,
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    exitCode: null,
    stderr: '',
  };
}

/** The fields a finding diagnostic is read from, so an absent one is caught here. */
function requiredFieldsMissing(document: Record<string, unknown>): string[] {
  const missing: string[] = [];
  if (!Array.isArray(document['findings'])) missing.push('findings array');
  if (!Array.isArray(document['scanners'])) missing.push('scanners array');
  const coverage = document['coverage'];
  if (typeof coverage !== 'object' || coverage === null || Array.isArray(coverage)) {
    missing.push('coverage block');
  }
  const scan = document['scan'];
  if (typeof scan !== 'object' || scan === null || Array.isArray(scan)) {
    missing.push('scan record');
  }
  return missing;
}

/**
 * The `arniko` this server runs.
 *
 * The binary beside the server wins, so an editor that installed one version of
 * the package analyses with that version rather than with whatever `arniko` the
 * shell happens to resolve first. A server and a CLI from two versions disagree
 * about the contract, and the failure would look like an empty findings list.
 */
export function defaultCommand(): string[] {
  try {
    const here = fileURLToPath(new URL('.', import.meta.url));
    const sibling = join(here, '..', 'cli.js');
    if (existsSync(sibling)) return [process.execPath, sibling];
  } catch {
    // A bundled build with no filesystem answer falls through to PATH.
  }
  return ['arniko'];
}

/** Runs the scan and reads what it wrote. */
export const analyse: Analyzer = async (request) => {
  const startedAt = new Date().toISOString();
  if (!existsSync(request.root)) {
    return {
      ok: false,
      failure: {
        kind: 'workspace_missing',
        reason: `the workspace folder ${request.root} does not exist, so nothing could be analysed`,
        exitCode: null,
        stderr: '',
      },
    };
  }
  const workDir = mkdtempSync(join(tmpdir(), 'arniko-lsp-'));
  const output = join(workDir, 'findings.json');
  const argv = [...request.command.slice(1), 'scan', '--format', 'json', '--output', output, '--target', request.root, ...request.args];
  const file = request.command[0];
  if (!file) {
    rmSync(workDir, { recursive: true, force: true });
    return { ok: false, failure: { kind: 'command_missing', reason: 'no analysis command is configured', exitCode: null, stderr: '' } };
  }

  let stderr = '';
  let exitCode: number | null = null;
  let killedForTime = false;

  try {
    const outcome = await new Promise<
      { kind: 'exit'; code: number | null; signal: NodeJS.Signals | null } | { kind: 'error'; error: NodeJS.ErrnoException }
    >((resolve) => {
      const child = spawn(file, argv, { cwd: request.root, stdio: ['ignore', 'pipe', 'pipe'] });
      const timer = setTimeout(() => {
        killedForTime = true;
        child.kill('SIGKILL');
      }, request.timeoutMs);

      child.stdout.on('data', () => {
        // Drained so a chatty adapter cannot block on a full pipe. The document
        // is the file, not stdout.
      });
      child.stderr.on('data', (chunk: Buffer) => {
        stderr += chunk.toString('utf8');
      });
      child.on('error', (error: NodeJS.ErrnoException) => {
        clearTimeout(timer);
        resolve({ kind: 'error', error });
      });
      child.on('close', (code, signal) => {
        clearTimeout(timer);
        resolve({ kind: 'exit', code, signal });
      });
    });

    if (outcome.kind === 'error') {
      const missing = outcome.error.code === 'ENOENT';
      return {
        ok: false,
        failure: {
          kind: missing ? 'command_missing' : 'crashed',
          reason: missing
            ? `the analysis command '${file}' is not on this machine or not executable`
            : `the analysis command could not start: ${outcome.error.message}`,
          exitCode: null,
          stderr: tail(stderr),
        },
      };
    }
    exitCode = outcome.code;
    if (killedForTime) {
      return {
        ok: false,
        failure: {
          kind: 'timed_out',
          reason: `the scan did not finish within ${Math.round(request.timeoutMs / 1000)}s and was stopped`,
          exitCode,
          stderr: tail(stderr),
        },
      };
    }
    if (outcome.signal !== null) {
      return {
        ok: false,
        failure: {
          kind: 'crashed',
          reason: `the scan was killed by ${outcome.signal} before it wrote a document`,
          exitCode,
          stderr: tail(stderr),
        },
      };
    }

    if (!existsSync(output)) {
      return {
        ok: false,
        failure: {
          kind: 'no_document',
          reason: `the scan exited ${exitCode ?? 'without a code'} and wrote no document`,
          exitCode,
          stderr: tail(stderr),
        },
      };
    }

    const text = readFileSync(output, 'utf8');
    const read = readAnalysisDocument(text);
    if (!read.ok) {
      return {
        ok: false,
        failure: {
          ...read.failure,
          exitCode,
          stderr: tail(stderr),
        },
      };
    }
    return { ...read, startedAt, finishedAt: new Date().toISOString(), exitCode, stderr: tail(stderr) };
  } catch (error) {
    return {
      ok: false,
      failure: {
        kind: 'crashed',
        reason: `the analysis could not be completed: ${error instanceof Error ? error.message : String(error)}`,
        exitCode,
        stderr: tail(stderr),
      },
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
};
