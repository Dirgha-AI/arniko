import type { ContractFinding } from '../contract/types.js';

/** The only finding categories this filter accepts. */
export const FINDING_CATEGORIES = ['security', 'correctness', 'maintainability'] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];

/** Explicit category metadata, separate from and keyed by finding identity. */
export type FindingCategoryMetadata = ReadonlyMap<ContractFinding, FindingCategory>;

const SUPPORTED_CATEGORIES: ReadonlySet<string> = new Set(FINDING_CATEGORIES);

function isFindingCategory(value: unknown): value is FindingCategory {
  return typeof value === 'string' && SUPPORTED_CATEGORIES.has(value);
}

export type CategoryExclusionReason = 'missing_metadata' | 'unsupported_metadata' | 'not_selected';

function unsupportedMetadataDescription(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(value);
  if (value === null || value === undefined) return String(value);
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean') {
    return `${String(value)} (${typeof value})`;
  }
  return `a value of type ${typeof value}`;
}

export interface CategoryFilterExclusion<F extends ContractFinding = ContractFinding> {
  finding: F;
  reason: CategoryExclusionReason;
  category: FindingCategory | null;
  explanation: string;
}

export interface CategoryFilterResult<F extends ContractFinding = ContractFinding> {
  findings: F[];
  excluded: Array<CategoryFilterExclusion<F>>;
}

/**
 * Filter findings by explicit category metadata without changing the findings.
 * Unsupported selections fail before metadata is read. Every excluded input
 * entry explains missing metadata, unsupported runtime metadata or no match.
 */
export function filterFindingsByCategory<F extends ContractFinding>(
  findings: readonly F[],
  metadata: FindingCategoryMetadata,
  selectedCategories: readonly string[],
): CategoryFilterResult<F> {
  const unsupported: unknown[] = [];
  for (const category of selectedCategories) {
    if (!isFindingCategory(category)) unsupported.push(category);
  }
  if (unsupported.length > 0) {
    const rendered = [...new Set(unsupported)]
      .map((value) => (typeof value === 'string' ? JSON.stringify(value) : String(value)))
      .join(', ');
    throw new TypeError(
      `unsupported finding category selection(s): ${rendered}; supported categories: ${FINDING_CATEGORIES.join(', ')}`,
    );
  }

  const selected = new Set(selectedCategories);
  const matched: F[] = [];
  const excluded: Array<CategoryFilterExclusion<F>> = [];

  for (const target of findings) {
    if (!metadata.has(target)) {
      excluded.push({
        finding: target,
        reason: 'missing_metadata',
        category: null,
        explanation: 'no explicit category metadata was supplied for this finding',
      });
      continue;
    }
    const category: unknown = metadata.get(target);
    if (!isFindingCategory(category)) {
      excluded.push({
        finding: target,
        reason: 'unsupported_metadata',
        category: null,
        explanation: `unsupported category metadata ${unsupportedMetadataDescription(category)}; supported categories are exactly ${FINDING_CATEGORIES.join(', ')}`,
      });
      continue;
    }
    if (selected.has(category)) {
      matched.push(target);
    } else {
      excluded.push({
        finding: target,
        reason: 'not_selected',
        category,
        explanation: `explicit category '${category}' is not selected`,
      });
    }
  }

  return { findings: matched, excluded };
}
