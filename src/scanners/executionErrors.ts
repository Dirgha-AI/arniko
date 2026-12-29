/**
 * Typed native per-source errors for the internal scanner report.
 *
 * This is a boundary, not a finding-normalisation rule. The adapter supplies
 * named errors from the engine report. Unknown metadata cannot become proof of
 * success or of coverage; it is omitted and remains `unknown`.
 */

import { clampReason } from './contract.js';
import type { RuleSourceExecutionError } from '../types/index.js';

export type NativeExecutionClass = 'canceled' | 'parser_error' | 'source_error';

/** Structured engine type/code identifiers only: never match warning prose. */
export function classifyNativeExecutionError(
  codes: readonly string[] | undefined,
): NativeExecutionClass {
  const normalised = codes?.map((code) => code.toLowerCase().replace(/[\s_-]+/g, '')) ?? [];
  if (['timeout', 'partialtimeout', 'interfiletimeout', 'timeoutinterfile', 'cancel', 'canceled', 'cancelled', 'abort', 'aborted', 'interrupted']
    .some((name) => normalised.includes(name))) return 'canceled';
  if (['parse', 'parseerror', 'parsererror', 'ruleparseerror', 'patternparseerror', 'syntaxerror', 'lexicalerror', 'invalidjson', 'invalidyaml']
    .some((name) => normalised.includes(name))) return 'parser_error';
  return 'source_error';
}

/** Engine diagnostics (not warnings concatenated into an advisory string). */
export interface NativeErrorDetail {
  readonly level?: string;
  readonly type?: string;
  readonly code?: string | number;
  readonly message?: string;
  readonly path?: string;
  readonly rule?: string;
  readonly ruleId?: string;
  readonly rule_id?: string;
}

/** A native identifier stays present even when the engine represents it as a number. */
function reasonCodes(type: unknown, code: unknown): string[] {
  return [type, code].filter(
    (code): code is string | number => typeof code === 'string' || (typeof code === 'number' && Number.isFinite(code)),
  ).map(String);
}

/** Retain every native error, not just the three the human summary shows. */
export function sourceDiagnostic(error: NativeErrorDetail): Omit<RuleSourceExecutionError, 'id'> {
  const codes = reasonCodes(error.type, error.code);
  return {
    reason: clampReason(`${error.type ? `${error.type}: ` : ''}${error.message ?? 'unknown error'}`),
    ...(codes.length > 0 ? { reasonCodes: codes } : {}),
    ...(typeof error.level === 'string' ? { level: error.level } : {}),
    ...(typeof error.type === 'string' ? { type: error.type } : {}),
    ...(typeof error.code === 'string' || (typeof error.code === 'number' && Number.isFinite(error.code))
      ? { nativeCode: error.code } : {}),
    ...(typeof error.path === 'string' ? { path: error.path } : {}),
    ...(typeof (error.rule_id ?? error.ruleId ?? error.rule) === 'string'
      ? { rule_id: error.rule_id ?? error.ruleId ?? error.rule } : {}),
  };
}

type NativeSourceDenial = NativeErrorDetail & {
  reason?: unknown;
  reasonCodes?: unknown;
  nativeCode?: unknown;
};

/** @internal Convert only this adapter's documented metadata into diagnostics. */
export function sourceErrorsFromMetadata(
  metadata: Record<string, unknown> | undefined,
): RuleSourceExecutionError[] | undefined {
  const sources = metadata?.['ruleSources'];
  if (!Array.isArray(sources)) return undefined;
  const errors: RuleSourceExecutionError[] = [];
  for (const source of sources) {
    if (typeof source !== 'object' || source === null) continue;
    const record = source as Record<string, unknown>;
    if (!Array.isArray(record['errors'])) continue;
    // Missing source identity is itself a fact to retain. Discarding these
    // diagnostics would turn valid native error evidence into no evidence.
    const recordedId = record['id'];
    const sourceId = typeof recordedId === 'string' && recordedId.trim() !== ''
      ? recordedId
      : '(no native source ID recorded)';
    for (const detail of record['errors'] as unknown[]) {
      if (typeof detail !== 'object' || detail === null) continue;
      const { reason, message, level, type, code, path, rule, ruleId, rule_id, nativeCode, reasonCodes: retained } = detail as NativeSourceDenial;
      const diagnostic = typeof reason === 'string' ? reason
        : typeof message === 'string' ? message
          : typeof type === 'string' ? `native ${type} error` : null;
      if (diagnostic === null) continue;
      // A native diagnostic is normalised once. The wrapper records its own
      // `{ reason, reasonCodes }`; the engine emits `{ type, code, message }`.
      // Retaining only the latter lost the timeout code at this boundary.
      const codes = Array.isArray(retained)
        ? retained.filter((value): value is string | number =>
            typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value))).map(String)
        : reasonCodes(type, code);
      errors.push({
        id: sourceId,
        reason: clampReason(diagnostic),
        ...(typeof record['configId'] === 'string' ? { configId: record['configId'] } : {}),
        ...(typeof record['configVersion'] === 'string' ? { configVersion: record['configVersion'] } : {}),
        ...(typeof level === 'string' ? { level } : {}),
        ...(typeof type === 'string' ? { type } : {}),
        ...(typeof nativeCode === 'string' || (typeof nativeCode === 'number' && Number.isFinite(nativeCode))
          ? { nativeCode }
          : typeof code === 'string' || (typeof code === 'number' && Number.isFinite(code)) ? { nativeCode: code } : {}),
        ...(typeof path === 'string' ? { path } : {}),
        ...(typeof (rule_id ?? ruleId ?? rule) === 'string' ? { rule_id: rule_id ?? ruleId ?? rule } : {}),
        ...(codes.length > 0 ? { reasonCodes: codes } : {}),
      });
    }
  }
  return errors;
}
