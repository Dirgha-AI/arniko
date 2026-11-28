/**
 * CVSS v3.1 base score from a vector string.
 *
 * The advisory feeds publish a vector and sometimes no severity word at all, so
 * a scanner that only reads words reports those records as unrated. The base
 * score is a closed formula from the specification, which is why it can be
 * computed offline and checked against the specification's own worked example in
 * the tests.
 *
 * CVSS v4.0 vectors are deliberately not scored here: their base score needs the
 * MacroVector lookup table, and a wrong number is worse than a recorded absence.
 */

export interface CvssV3Result {
  score: number;
  vector: string;
}

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

/** The specification's round-up: the smallest number with one decimal place that is not less. */
function roundUp(value: number): number {
  const integer = Math.round(value * 100000);
  if (integer % 10000 === 0) return integer / 100000;
  return (Math.floor(integer / 10000) + 1) / 10;
}

/** Parses and scores a CVSS v3.0/v3.1 base vector, or returns null. */
export function scoreCvssV3(vector: string): CvssV3Result | null {
  if (!/^CVSS:3\.[01]\//i.test(vector)) return null;

  const parts = new Map<string, string>();
  for (const segment of vector.split('/').slice(1)) {
    const [key, value] = segment.split(':');
    if (!key || !value) continue;
    parts.set(key.toUpperCase(), value.toUpperCase());
  }

  const scope = parts.get('S');
  const attackVector = AV[parts.get('AV') ?? ''];
  const attackComplexity = AC[parts.get('AC') ?? ''];
  const privileges = scope === 'C' ? PR_CHANGED[parts.get('PR') ?? ''] : PR_UNCHANGED[parts.get('PR') ?? ''];
  const userInteraction = UI[parts.get('UI') ?? ''];
  const confidentiality = CIA[parts.get('C') ?? ''];
  const integrity = CIA[parts.get('I') ?? ''];
  const availability = CIA[parts.get('A') ?? ''];

  if (
    (scope !== 'U' && scope !== 'C') ||
    attackVector === undefined ||
    attackComplexity === undefined ||
    privileges === undefined ||
    userInteraction === undefined ||
    confidentiality === undefined ||
    integrity === undefined ||
    availability === undefined
  ) {
    return null;
  }

  const iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  const impact =
    scope === 'C' ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * attackVector * attackComplexity * privileges * userInteraction;

  if (impact <= 0) return { score: 0, vector };
  const raw = scope === 'C' ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  return { score: roundUp(raw), vector };
}

/** Arniko's five-level scale from a base score, the same boundaries the scanner contract uses. */
export function severityFromScore(score: number): 'critical' | 'high' | 'medium' | 'low' | 'info' {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}
