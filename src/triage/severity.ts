/**
 * Severity normalisation into the canonical scale.
 *
 * One decision per finding, with its evidence: a CVSS vector when one was
 * given, then a numeric score, then a SARIF level, then the tool's own word.
 * The original value is kept on the assessment, so a report can print both the
 * canonical level and what the scanner said.
 */

import { parseCvss } from './cvss.js';
import type { CanonicalSeverity, CvssResult, SeverityAssessment, SeveritySource, TriageFinding } from './types.js';

/**
 * Labels the tools in this tree use for the same five levels, plus `unknown`.
 *
 * Deliberately exhaustive over synonyms rather than clever: `negligible` from
 * grype, `Negligible`, `blocker`, `moderate`, `informational` and `Unknown` all
 * appear in adapter output, and an unrecognised word must not silently become
 * `info`.
 */
const SEVERITY_BY_LABEL: Record<string, CanonicalSeverity> = {
  critical: 'critical',
  crit: 'critical',
  blocker: 'critical',
  severe: 'critical',
  high: 'high',
  error: 'high',
  major: 'high',
  medium: 'medium',
  moderate: 'medium',
  warning: 'medium',
  warn: 'medium',
  low: 'low',
  minor: 'low',
  negligible: 'low',
  note: 'low',
  info: 'info',
  informational: 'info',
  none: 'info',
  unknown: 'unknown',
  undefined: 'unknown',
};

/** SARIF result levels, as the format defines them. */
const SEVERITY_BY_SARIF_LEVEL: Record<string, CanonicalSeverity> = {
  error: 'high',
  warning: 'medium',
  note: 'low',
  none: 'info',
};

/** A tool's word, mapped; anything unrecognised is `unknown`, never `info`. */
export function severityFromLabel(value: unknown): CanonicalSeverity {
  if (value === null || value === undefined) return 'unknown';
  const key = String(value).trim().toLowerCase();
  return Object.hasOwn(SEVERITY_BY_LABEL, key) ? (SEVERITY_BY_LABEL[key] ?? 'unknown') : 'unknown';
}

/** A SARIF level, mapped; an unrecognised level is `unknown`. */
export function severityFromSarifLevel(level: unknown): CanonicalSeverity {
  if (level === null || level === undefined) return 'unknown';
  const key = String(level).trim().toLowerCase();
  return Object.hasOwn(SEVERITY_BY_SARIF_LEVEL, key) ? (SEVERITY_BY_SARIF_LEVEL[key] ?? 'unknown') : 'unknown';
}

/** A numeric CVSS-like score, mapped; anything outside 0..10 is not a score. */
export function severityFromScore(score: number): CanonicalSeverity {
  if (!Number.isFinite(score) || score < 0 || score > 10) return 'unknown';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

/** A vector wherever the finding keeps one, in the order the newer format wins. */
function cvssOf(input: Pick<TriageFinding, 'cvss' | 'severity'>): CvssResult | null {
  const cvss = input.cvss;
  if (typeof cvss === 'string') return parseCvss(cvss);
  if (cvss && typeof cvss === 'object') {
    for (const vector of [cvss.v4Vector, cvss.v3Vector, cvss.vector]) {
      if (typeof vector === 'string') {
        const parsed = parseCvss(vector);
        if (parsed) return parsed;
      }
    }
  }
  if (typeof input.severity === 'string' && input.severity.trim().toUpperCase().startsWith('CVSS:')) {
    return parseCvss(input.severity);
  }
  return null;
}

/** A numeric score the finding carries, when no vector did. */
function scoreOf(input: Pick<TriageFinding, 'cvss' | 'severity'>): number | null {
  const cvss = input.cvss;
  if (cvss && typeof cvss === 'object') {
    for (const score of [cvss.v3Score, cvss.score]) {
      if (typeof score === 'number' && Number.isFinite(score) && score >= 0 && score <= 10) return score;
    }
  }
  return null;
}

/**
 * Assesses one finding's severity.
 *
 * The vector wins because it is the only input that explains itself; a bare
 * score is next; a SARIF level is a statement about the result rather than the
 * weakness, so it is only consulted when the tool said nothing else; the label
 * is the last word.
 */
export function assessSeverity(input: Pick<TriageFinding, 'cvss' | 'severity' | 'level'>): SeverityAssessment {
  const original = typeof input.severity === 'number' ? input.severity : input.severity == null ? null : String(input.severity);

  const vector = cvssOf(input);
  if (vector) return { severity: severityFromScore(vector.baseScore), source: 'cvss', cvss: vector, original };

  const score = scoreOf(input);
  if (score !== null) return { severity: severityFromScore(score), source: 'score', cvss: null, original };

  if (input.level !== undefined && input.level !== null && String(input.level).trim() !== '') {
    const severity = severityFromSarifLevel(input.level);
    if (severity !== 'unknown') return { severity, source: 'sarif-level', cvss: null, original };
  }

  const severity = severityFromLabel(input.severity);
  const source: SeveritySource = severity === 'unknown' ? 'unknown' : 'label';
  return { severity, source, cvss: null, original };
}

/**
 * The canonical level projected onto the five-level scale the scan model and
 * every existing surface carry. `unknown` becomes `info` here, and only here:
 * the assessment keeps the answer, so a caller that prints this can still say
 * the severity was not known.
 */
export function severityForScanModel(value: unknown): 'critical' | 'high' | 'medium' | 'low' | 'info' {
  if (typeof value === 'number') {
    const severity = severityFromScore(value);
    return severity === 'unknown' || severity === 'info' ? 'info' : severity;
  }
  if (typeof value === 'string' && value.trim().toUpperCase().startsWith('CVSS:')) {
    const parsed = parseCvss(value);
    if (parsed) {
      const severity = severityFromScore(parsed.baseScore);
      return severity === 'unknown' || severity === 'info' ? 'info' : severity;
    }
  }
  const severity = severityFromLabel(value);
  return severity === 'unknown' || severity === 'info' ? 'info' : severity;
}

/** Ordering on the canonical scale, most severe first; `unknown` sits below `info`. */
export function canonicalSeverityRank(severity: CanonicalSeverity): number {
  switch (severity) {
    case 'critical':
      return 5;
    case 'high':
      return 4;
    case 'medium':
      return 3;
    case 'low':
      return 2;
    case 'info':
      return 1;
    case 'unknown':
      return 0;
  }
}
