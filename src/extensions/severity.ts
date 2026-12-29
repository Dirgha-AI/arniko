import { Buffer } from 'node:buffer';
import type { Severity } from '../contract/types.js';

/** Rule authors supply these three configuration levels, not `info`. */
export const RULE_SEVERITY_LEVELS = ['low', 'medium', 'high'] as const;
export type RuleSeverityLevel = (typeof RULE_SEVERITY_LEVELS)[number];
export const COMPUTED_SEVERITY = 'computed' as const;
export const MAX_RULE_METADATA_DESCRIPTION_BYTES = 16 * 1024;

const ESCALATION = {
  low: { low: 'low', medium: 'low', high: 'medium' },
  medium: { low: 'low', medium: 'medium', high: 'high' },
  high: { low: 'medium', medium: 'high', high: 'critical' },
} as const satisfies Readonly<Record<RuleSeverityLevel, Readonly<Record<RuleSeverityLevel, Exclude<Severity, 'info'>>>>>;

function isLevel(value: unknown): value is RuleSeverityLevel {
  return typeof value === 'string' && (RULE_SEVERITY_LEVELS as readonly string[]).includes(value);
}

export function deriveSeverity(likelihood: RuleSeverityLevel, impact: RuleSeverityLevel): Exclude<Severity, 'info'> {
  return ESCALATION[likelihood][impact];
}

interface NativeSeverityInput {
  severity?: string;
  description?: string;
  metadata?: Readonly<Record<string, unknown>>;
}

export type SeverityResolution =
  | { ok: true; severity: Severity; description?: string }
  | { ok: false; path: string; message: string };

/** Resolve only configured rule inputs, never reachability, observations or risk factors. */
export function resolveSeverity(
  rule: NativeSeverityInput,
  rulePath: string,
  literalSeverity: Severity | null,
  literalMessage: string
): SeverityResolution {
  const { severity, metadata, description } = rule;
  const likelihood = metadata?.likelihood;
  const impact = metadata?.impact;
  const computed = severity === COMPUTED_SEVERITY || (severity === undefined && (likelihood !== undefined || impact !== undefined));

  if (computed) {
    if (!isLevel(likelihood) || (!isLevel(impact))) {
      return {
        ok: false,
        path: `${rulePath}.metadata`,
        message:
          'metadata.likelihood and metadata.impact must both be low, medium or high to compute severity; a missing or partial pair has no default',
      };
    }
    const metadataDescription = metadata?.description;
    if (description === undefined && metadataDescription !== undefined) {
      if (
        typeof metadataDescription !== 'string' ||
        metadataDescription.length === 0 ||
        Buffer.byteLength(metadataDescription, 'utf8') > MAX_RULE_METADATA_DESCRIPTION_BYTES
      ) {
        return {
          ok: false,
          path: `${rulePath}.metadata.description`,
          message: `metadata.description must be a non-empty string of at most ${MAX_RULE_METADATA_DESCRIPTION_BYTES} UTF-8 bytes`,
        };
      }
    }
    return {
      ok: true,
      severity: deriveSeverity(likelihood, impact),
      description: description ?? (typeof metadataDescription === 'string' ? metadataDescription : undefined),
    };
  }

  if (literalSeverity !== null && (likelihood !== undefined || impact !== undefined)) {
    return {
      ok: false,
      path: `${rulePath}.metadata`,
      message: 'metadata.likelihood and metadata.impact are forbidden when a literal severity is supplied',
    };
  }
  return literalSeverity === null
    ? { ok: false, path: `${rulePath}.severity`, message: literalMessage }
    : { ok: true, severity: literalSeverity, description };
}
