/** CI execution is separate from findings and target coverage. */
import type { RuleSourceExecutionError, ScannerReport } from '../types/index.js';
import type { GateResult } from './types.js';
import { CI_EXIT } from './types.js';
export { sourceErrorsFromMetadata } from '../scanners/executionErrors.js';

export type CiExecutionCode = 'scanner_failed' | 'parser_error' | 'source_error' | 'canceled';
export interface CiExecutionError extends RuleSourceExecutionError {
  /** `side:tool:source`, or `side:scan` when no adapter was reached. */
  side: 'base' | 'head';
  /** The scanner, distinct from the requested rule-source id. */
  tool?: string;
  code: CiExecutionCode;
  detail: string;
}
export interface CiExecutionOutcome { errors: CiExecutionError[] }
export interface ExecutionScan {
  status: 'completed' | 'failed' | 'cancelled' | 'canceled';
  /** CI's callback boundary permits cancellation: the orchestrator records deadline cancellation as failed. */
  error?: string;
  scanners: ScannerReport[];
}
export interface CiExecutionInput { base?: ExecutionScan; head?: ExecutionScan }

import { classifyNativeExecutionError } from '../scanners/executionErrors.js';

/** Native cancellation/timeout codes, not warning prose. */
function hasCode(codes: readonly string[] | undefined, names: readonly string[]): boolean {
  const normalised = codes?.map((code) => code.toLowerCase().replace(/[\s_-]+/g, '')) ?? [];
  return names.some((name) => normalised.includes(name));
}
const CANCELED = ['timeout', 'partialtimeout', 'interfiletimeout', 'timeoutinterfile', 'cancel', 'canceled', 'cancelled', 'abort', 'aborted', 'interrupted'] as const;
const PARSER = ['parse', 'parseerror', 'parsererror', 'ruleparseerror', 'patternparseerror', 'syntaxerror', 'lexicalerror', 'invalidjson', 'invalidyaml'] as const;

function sourceError(raw: RuleSourceExecutionError, side: 'base' | 'head', tool: string): CiExecutionError {
  // The full ID includes the actual adapter, not a later-normalised scanner kind.
  const id = `${side}:${tool}:${raw.id}`;
  return {
    ...raw, id, side, tool,
    code: classifyNativeExecutionError(raw.reasonCodes),
    detail: `${id}: ${raw.reason}`,
  };
}

export function scanErrors(raw: ExecutionScan, side: 'base' | 'head'): CiExecutionError[] {
  const errors: CiExecutionError[] = [];
  if ((raw.status as string) === 'cancelled' || (raw.status as string) === 'canceled') {
    const reason = raw.error ?? `${side} scan canceled`;
    errors.push({ id: `${side}:scan`, side, code: 'canceled', reason, detail: reason, reasonCodes: ['cancel'] });
  }
  for (const scanner of raw.scanners) {
    if (scanner.status === 'failed' && (scanner.sourceErrors?.length ?? 0) === 0) {
      const codes = scanner.failureKind ? [scanner.failureKind] : [];
      const reason = scanner.reason ?? 'no reason recorded';
      errors.push({
        id: `${side}:${scanner.tool}`, side, tool: scanner.tool,
        code: hasCode(codes, CANCELED) ? 'canceled' : hasCode(codes, PARSER) ? 'parser_error' : 'scanner_failed',
        reason,
        detail: `${scanner.tool} failed at ${side}${scanner.failureKind ? ` (${scanner.failureKind})` : ''}: ${reason}`,
        ...(codes.length ? { reasonCodes: codes } : {}),
      });
    }
    // One failed row can retain several source diagnostics. Do not synthesize
    // another generic row over them, or discard usable findings beside them.
    for (const source of scanner.sourceErrors ?? []) errors.push(sourceError(source, side, scanner.tool));
  }
  return errors.filter((error, index) => errors.findIndex((candidate) =>
    candidate.side === error.side && candidate.id === error.id && candidate.tool === error.tool &&
    candidate.code === error.code && candidate.level === error.level && candidate.type === error.type &&
    candidate.nativeCode === error.nativeCode && candidate.reason === error.reason && candidate.path === error.path &&
    candidate.rule_id === error.rule_id
  ) === index);
}

/** Missing coverage stays in `notCompared`; it is never inferred as an execution error. */
export function buildCiExecutionOutcome(input: CiExecutionInput): CiExecutionOutcome {
  return { errors: [...(input.base ? scanErrors(input.base, 'base') : []), ...(input.head ? scanErrors(input.head, 'head') : [])] };
}

export type ExecutionPolicy = Pick<CiExecutionOutcome, 'errors'> & {
  outcome: 'pass' | 'inconclusive';
  exitCode: number;
  processExitCode: number;
};
/** Fail-open changes only the process exit. The execution outcome does not become a pass. */
export function policyForExecutionOutcome(
  execution: Pick<CiExecutionOutcome, 'errors'>,
  suppressErrors: boolean,
): ExecutionPolicy {
  return {
    errors: [...execution.errors],
    outcome: execution.errors.length === 0 ? 'pass' : 'inconclusive',
    exitCode: execution.errors.length === 0 ? 0 : 2,
    processExitCode: execution.errors.length === 0 || suppressErrors ? 0 : 2,
  };
}

export interface ExecutionGatePolicy {
  /** True only when suppression actually changed this invocation's process exit. */
  errorsSuppressed: boolean;
  processExitCode: number;
}

/**
 * Suppress process exit 2 only when every inconclusive reason carries execution
 * provenance and no finding independently matched the fail policy. The gate and
 * its reasons are never rewritten. A legacy result without this additive
 * projection keeps the pre-existing suppression behavior.
 */
export function executionGatePolicy(
  gate: GateResult,
  execution: CiExecutionOutcome | undefined,
  suppressErrors: boolean,
): ExecutionGatePolicy {
  const errorsSuppressed = suppressErrors && gate.outcome === 'inconclusive' && (
    execution === undefined || (
      execution.errors.length > 0 && gate.matched.length === 0 && gate.inconclusive.length > 0 &&
      gate.inconclusive.every((reason) => reason.executionDerived === true)
    )
  );
  return { errorsSuppressed, processExitCode: errorsSuppressed ? CI_EXIT.pass : gate.exitCode };
}

/** The side belongs to the caller; default only preserves existing `scanTree` consumers. */
export function executionFromScan(raw: ExecutionScan, side: 'base' | 'head' = 'head'): CiExecutionOutcome {
  return buildCiExecutionOutcome({ [side]: raw });
}
