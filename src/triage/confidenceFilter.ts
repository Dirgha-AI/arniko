/**
 * Filter existing contract findings by explicit rule-author confidence.
 *
 * Native judgement confidence describes analysis support, not the rule author's
 * assessment. Supplemental context therefore lives outside the finding, keyed
 * by its stable id. No native finding field is read as a fallback or modified.
 */
import { CONFIDENCES, type Confidence, type ContractFinding } from '../contract/types.js';

/** The finite labels accepted for rule-author confidence. */
export const AUTHOR_CONFIDENCES = CONFIDENCES;

/** Explicit supplemental metadata supplied by the caller. */
export interface AuthorConfidenceContext {
  readonly kind: 'rule_author';
  readonly confidence: Confidence;
}

/** Author-confidence context kept apart from native findings. */
export type AuthorConfidenceContextByFindingId = Readonly<
  Record<string, AuthorConfidenceContext | null | undefined>
>;

/** Why a finding did not pass this filter row. */
export type ConfidenceFilterExclusionCode =
  | 'missing_author_confidence'
  | 'unsupported_author_confidence'
  | 'author_confidence_not_selected';

/** An original finding and the explanation for its exclusion. */
export interface ConfidenceFilterExclusion<T extends ContractFinding = ContractFinding> {
  readonly finding: T;
  readonly code: ConfidenceFilterExclusionCode;
  readonly explanation: string;
}

/** Matched findings and retained, explained exclusions. */
export interface ConfidenceFilterResult<T extends ContractFinding = ContractFinding> {
  readonly findings: T[];
  readonly exclusions: ConfidenceFilterExclusion<T>[];
}

function isConfidence(value: unknown): value is Confidence {
  return typeof value === 'string' && (AUTHOR_CONFIDENCES as readonly string[]).includes(value);
}

function validateSelection(selected: readonly Confidence[]): void {
  const unsupported: unknown[] = [];
  for (const level of selected) {
    if (!isConfidence(level)) unsupported.push(level);
  }
  if (unsupported.length > 0) {
    const rendered = unsupported.map((level) => String(level)).join(', ');
    throw new TypeError(`Unsupported confidence selection: ${rendered}; expected low, medium or high`);
  }
}

/**
 * Apply exact OR selections over explicit author-confidence labels.
 *
 * Every omitted finding retains its original object in an explained exclusion.
 * Other filter rows can be applied to `result.findings` for AND semantics.
 */
export function filterFindingsByAuthorConfidence<T extends ContractFinding>(
  findings: readonly T[],
  authorConfidenceByFindingId: AuthorConfidenceContextByFindingId,
  selected: readonly Confidence[],
): ConfidenceFilterResult<T> {
  validateSelection(selected);
  const selectedSet = new Set<Confidence>(selected);
  const matched: T[] = [];
  const exclusions: ConfidenceFilterExclusion<T>[] = [];

  for (const finding of findings) {
    const context = Object.hasOwn(authorConfidenceByFindingId, finding.id)
      ? authorConfidenceByFindingId[finding.id]
      : undefined;
    if (context === null || context === undefined) {
      exclusions.push({
        finding,
        code: 'missing_author_confidence',
        explanation: `Finding ${finding.id} has no explicit rule-author confidence metadata. Native judgement confidence is not a substitute.`,
      });
      continue;
    }
    if (context.kind !== 'rule_author' || !isConfidence(context.confidence)) {
      exclusions.push({
        finding,
        code: 'unsupported_author_confidence',
        explanation: `Finding ${finding.id} has malformed or unsupported author-confidence metadata; expected kind rule_author and confidence low, medium or high.`,
      });
      continue;
    }
    if (!selectedSet.has(context.confidence)) {
      const explanation =
        selectedSet.size === 0
          ? `Finding ${finding.id} was excluded because no confidence labels were selected.`
          : `Finding ${finding.id} has rule-author confidence ${context.confidence}, which is not one of the selected labels.`;
      exclusions.push({ finding, code: 'author_confidence_not_selected', explanation });
      continue;
    }
    matched.push(finding);
  }

  return { findings: matched, exclusions };
}
