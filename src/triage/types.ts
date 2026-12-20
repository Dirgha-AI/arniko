/**
 * Triage types: one finding in, one canonical severity and one identity out.
 *
 * The scanner adapters each speak their own dialect. This module's vocabulary is
 * what the rest of the product agrees on: the severity scale a report can print,
 * the class of thing a finding is, and the identity that survives a rerun, a
 * reordered report and a different checkout path.
 */

/**
 * The canonical severity scale.
 *
 * `unknown` is a real answer, not a zero: a finding whose tool said nothing and
 * carried no score is not `info`, because `info` is a decision that it matters
 * little and `unknown` says nobody decided. The five named levels are the ones
 * every existing surface already uses, so a consumer that cannot handle
 * `unknown` can drop to `severityForScanModel` and get `info` with the reason
 * kept beside it.
 */
export type CanonicalSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

/**
 * What kind of issue a finding is.
 *
 * The class decides which pieces make up a fingerprint: a secret is identified
 * by its content and not by the line it sits on, a package vulnerability by the
 * package and the advisory, an IaC issue by the check and the resource.
 */
export type FindingClass = 'secret' | 'vulnerability' | 'sast' | 'iac' | 'sbom' | 'other';

/** A parsed CVSS vector and its base score. */
export interface CvssResult {
  version: '3.0' | '3.1' | '4.0';
  /** The vector as given, trimmed. */
  vector: string;
  /** Base metrics, keyed and valued in upper case. */
  metrics: Record<string, string>;
  baseScore: number;
  /** The qualitative rating the specification assigns to the score. */
  rating: 'none' | 'low' | 'medium' | 'high' | 'critical';
}

/** Where a severity came from, so a reader can weigh it. */
export type SeveritySource = 'cvss' | 'score' | 'sarif-level' | 'label' | 'unknown';

/** A severity decision with the evidence and the original value kept. */
export interface SeverityAssessment {
  severity: CanonicalSeverity;
  source: SeveritySource;
  /** The parsed vector, when one was given. */
  cvss: CvssResult | null;
  /** The tool's own word or number, unchanged. */
  original: string | number | null;
}

/**
 * The finding shape triage reads.
 *
 * Structural rather than nominal: the orchestrator's `Finding`, a contract
 * input and an adapter's `ScanFinding` all satisfy it, so a caller passes what
 * it already holds instead of converting. Every field is optional except the two
 * every finding has.
 */
export interface TriageFinding {
  tool: string;
  title: string;
  description?: string;
  message?: string;
  ruleId?: string;
  rule?: string;
  file?: string;
  line?: number;
  column?: number;
  cwe?: string;
  category?: string;
  severity?: string | number;
  evidence?: string;
  metadata?: Record<string, unknown>;
  /**
   * A CVSS vector the adapter carried, when it did. The orchestrator puts a
   * parsed score in `metadata.cvssScore`; a vector stays where the tool put it.
   */
  cvss?: string | { vector?: string; v3Vector?: string; v4Vector?: string; v3Score?: number; score?: number };
  /** A SARIF result level, when the finding came through SARIF. */
  level?: string;
  [key: string]: unknown;
}

/** Everything that makes up one finding's identity. */
export interface Fingerprint {
  findingClass: FindingClass;
  /** The rule or check id, normalised; the title when the finding names none. */
  rule: string;
  /** The normalised location, `file:line:column`; empty when the finding has none. */
  location: string;
  /** A digest of the finding's content, never of a raw secret. */
  contentHash: string;
  /** `class|rule|location|contentHash`, hashed: the exact-duplicate key. */
  key: string;
  /** What makes two findings the same underlying issue across tools. */
  correlationKey: string;
}

/** One finding after triage. */
export interface TriagedFinding {
  /** Deterministic id, `fnd_` plus 16 hex characters. */
  id: string;
  fingerprint: string;
  correlationId: string | null;
  /** What made this finding correlate with others; never a raw secret. */
  correlationKey: string;
  findingClass: FindingClass;
  severity: CanonicalSeverity;
  severitySource: SeveritySource;
  cvss: CvssResult | null;
  originalSeverity: string | number | null;
  /** Every tool that reported this exact finding, sorted. */
  sources: string[];
  /** How many input findings this one stands for; 1 when it is alone. */
  mergedCount: number;
  /** Ids of findings correlated with this one but not merged into it. */
  related: string[];
  /** The survivor, with the merged sources recorded in its metadata. */
  finding: TriageFinding;
}

/** Findings that describe one underlying issue without being exact duplicates. */
export interface CorrelationGroup {
  correlationKey: string;
  correlationId: string;
  findingIds: string[];
}

/** What a dedup pass did, measured rather than asserted. */
export interface DedupMetrics {
  input: number;
  output: number;
  /** Findings merged into another: `input - output`. */
  merged: number;
  /** `merged / input`, 0 when there was nothing to merge. */
  reduction: number;
  correlatedGroups: number;
  correlatedFindings: number;
  byClass: Record<FindingClass, { input: number; output: number; merged: number }>;
  bySeverity: Record<CanonicalSeverity, number>;
}

/** The result of one dedup pass. */
export interface TriageResult {
  findings: TriagedFinding[];
  correlations: CorrelationGroup[];
  metrics: DedupMetrics;
}
