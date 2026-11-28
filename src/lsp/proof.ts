/**
 * Running a proof from the editor.
 *
 * `arniko verify --finding <file>:<line>` is the only path to `exploitable`
 * (`src/verify/state.ts`), and it prints the proof record on stdout. This module
 * runs it and reads the record, so the editor gains no second road to the one
 * state that requires execution.
 *
 * Two failures would look alike without care. `not-reproducible` is a check that
 * ran and did not reproduce the finding. `inconclusive` is a check that did not
 * run: no container, no template, a timeout, a record that never arrived. The
 * second is not a softer version of the first, and neither of them lowers a
 * finding's state. The record decides, and a record that cannot be read is
 * `inconclusive` with the reason saying so.
 */

import { spawn } from 'node:child_process';
import { stateForRecord } from '../verify/state.js';
import { normaliseCwe } from '../verify/verifier.js';
import type { ContractFinding } from '../contract/types.js';
import type { ProofNote } from './diagnostics.js';

export interface ProofOutcome extends ProofNote {
  /** The record as the CLI printed it, when one was printed. For the evidence file. */
  raw: unknown;
}

/** The two fields of a record a person needs to reproduce the run. */
function runDetails(record: unknown): { image?: string; assertion?: string } {
  if (typeof record !== 'object' || record === null) return {};
  const execution = (record as { execution?: unknown }).execution;
  const assertion = (record as { assertion?: unknown }).assertion;
  const details: { image?: string; assertion?: string } = {};
  if (typeof execution === 'object' && execution !== null) {
    const image = (execution as { image?: unknown }).image;
    if (typeof image === 'string' && image.length > 0) details.image = image;
  }
  if (typeof assertion === 'object' && assertion !== null) {
    const message = (assertion as { message?: unknown }).message;
    if (typeof message === 'string' && message.length > 0) details.assertion = message;
  }
  return details;
}

export interface ProofRequest {
  finding: ContractFinding;
  /** Absolute workspace root. `arniko verify` resolves the finding against it. */
  root: string;
  /** The command and its leading arguments, e.g. `['arniko']`. */
  command: readonly string[];
  timeoutMs: number;
}

export type Prover = (request: ProofRequest) => Promise<ProofOutcome>;

const VERDICTS = ['proven', 'not-reproducible', 'inconclusive'] as const;

function inconclusive(reason: string): ProofOutcome {
  return { verdict: 'inconclusive', reason, at: new Date().toISOString(), raw: null };
}

/**
 * Reads the record `arniko verify` printed.
 *
 * `src/verify/state.ts` is applied rather than trusted: a record that says
 * `proven` with no execution or no failing assertion throws there, and the
 * editor sees `inconclusive` with the reason. Two surfaces reading one record
 * must not reach two verdicts about whether anything ran.
 */
export function readProofRecord(stdout: string): ProofOutcome {
  const text = stdout.trim();
  if (text.length === 0) return inconclusive('arniko verify printed no proof record');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return inconclusive('arniko verify printed output that is not a proof record');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return inconclusive('arniko verify printed a record that is not an object');
  }
  const record = parsed as { verdict?: unknown; reason?: unknown };
  const verdict = record.verdict;
  if (typeof verdict !== 'string' || !(VERDICTS as readonly string[]).includes(verdict)) {
    return inconclusive(`the proof record names no verdict this editor knows: '${String(verdict ?? 'none')}'`);
  }
  const reason = typeof record.reason === 'string' && record.reason.trim().length > 0 ? record.reason : 'the record gave no reason';
  try {
    stateForRecord(parsed as Parameters<typeof stateForRecord>[0]);
  } catch (error) {
    return inconclusive(error instanceof Error ? error.message : String(error));
  }
  return {
    verdict: verdict as ProofNote['verdict'],
    reason,
    at: new Date().toISOString(),
    ...runDetails(parsed),
    raw: parsed,
  };
}

/**
 * The `arniko verify` arguments for a finding, or null when no check can run.
 *
 * A finding needs a file and a line, and its CWE needs a template. Offering a
 * proof action for a CWE with no template is a button that cannot keep its
 * promise: `arniko verify` would answer `inconclusive` every time, and a person
 * would read a list of them as "the checks do not work" rather than as "this
 * class of finding has no executable check yet".
 */
export function proofArguments(finding: ContractFinding): string[] | null {
  const location = finding.location;
  if (!location || typeof location.file !== 'string' || !Number.isInteger(location.line)) return null;
  if (!finding.cwe) return null;
  const cwe = normaliseCwe(finding.cwe);
  if (!cwe) return null;
  return ['verify', '--finding', `${location.file}:${location.line}`, '--cwe', cwe];
}

/** Runs the check and returns what the record says. Never promotes on its own. */
export const runProof: Prover = async (request) => {
  const args = proofArguments(request.finding);
  if (!args) return inconclusive('the finding names no file and line, so no check can be generated for it');
  const [file, ...leading] = request.command;
  if (!file) return inconclusive('no analysis command is configured, so no check could run');

  let stdout = '';
  let stderr = '';
  let killedForTime = false;

  try {
    const outcome = await new Promise<
      { kind: 'exit'; code: number | null; signal: NodeJS.Signals | null } | { kind: 'error'; error: NodeJS.ErrnoException }
    >((resolve) => {
      const child = spawn(file, [...leading, ...args], { cwd: request.root, stdio: ['ignore', 'pipe', 'pipe'] });
      const timer = setTimeout(() => {
        killedForTime = true;
        child.kill('SIGKILL');
      }, request.timeoutMs);
      child.stdout.on('data', (chunk: Buffer) => {
        stdout += chunk.toString('utf8');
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
      return inconclusive(`the check could not start: ${outcome.error.message}`);
    }
    if (killedForTime) {
      return inconclusive(`the check did not finish within ${Math.round(request.timeoutMs / 1000)}s and was stopped`);
    }
    if (stdout.trim().length === 0) {
      const detail = stderr.trim().split('\n').filter((line) => line.trim().length > 0)[0];
      return inconclusive(detail ? `the check produced no record: ${detail}` : 'the check produced no record');
    }
    return readProofRecord(stdout);
  } catch (error) {
    return inconclusive(`the check could not be completed: ${error instanceof Error ? error.message : String(error)}`);
  }
};
