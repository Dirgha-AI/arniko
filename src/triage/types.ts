/**
 * Triage types: one finding in, one canonical severity and one identity out.
 *
 * The scanner adapters each speak their own dialect. This module's vocabulary is
 * what the rest of the product agrees on: the severity scale a report can print,
 * the class of thing a finding is, and the identity that survives a rerun, a
 * reordered report and a different checkout path.
 */

import type { FindingState } from '../contract/types.js';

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

/**
 * Local deliberation over imported external findings.
 *
 * An external finding is an observation with its own identity, source and
 * verdict. A local person or policy may accept, override or ignore it; the
 * record keeps the native finding's state unchanged, keeps the external
 * verdict and model as reported, and keeps the actor, purpose and rationale
 * apart from both. A failure is a record with a reason, never a closure.
 */
export const DELIBERATION_ACTIONS = ['accept', 'override', 'ignore'] as const;
export type DeliberationAction = (typeof DELIBERATION_ACTIONS)[number];
export const DELIBERATION_ROLES = ['owner', 'admin', 'member', 'viewer', 'policy'] as const;
export type DeliberationRole = (typeof DELIBERATION_ROLES)[number];
export const DELIBERATION_TRUSTS = ['human', 'policy', 'external-model', 'unknown'] as const;
export type DeliberationTrust = (typeof DELIBERATION_TRUSTS)[number];
export const DELIBERATION_STATUSES = ['recorded', 'rejected', 'conflict', 'partial', 'cancelled', 'failed'] as const;
export type DeliberationStatus = (typeof DELIBERATION_STATUSES)[number];
export const DELIBERATION_FAILURE_CODES = [
  'unauthorized', 'missing_context', 'conflicting_identity', 'malformed_external', 'cross_tenant',
  'cancelled', 'hook_unavailable', 'model_read_error', 'target_read_error', 'external_removed',
  'duplicate_deliberation',
] as const;
export type DeliberationFailureCode = (typeof DELIBERATION_FAILURE_CODES)[number];
/** The external finding's own identity and provenance. Never a native finding id. */
export interface ExternalFindingIdentity {
  source: string; model: string | null; externalId: string;
  verdict: string | null; tenantId: string | null; originPath: string | null;
}
/** The external identity as stored on a record: a cross-tenant refusal redacts fields to null. */
export interface RecordedExternalIdentity extends Omit<ExternalFindingIdentity, 'externalId'> {
  externalId: string | null;
}
export interface DeliberationTarget { nativeFindingId: string | null; nativeState: FindingState | null; external: ExternalFindingIdentity; }
export interface RecordedDeliberationTarget { nativeFindingId: string | null; nativeState: FindingState | null; external: RecordedExternalIdentity; }
export interface DeliberationActor { id: string; role: DeliberationRole; trust: DeliberationTrust; tenantId: string | null; }
export interface DeliberationScope { tenantId: string | null; projectId: string | null; path: string | null; }
export interface DeliberationPrevious { id: string; action: DeliberationAction; status: DeliberationStatus; source?: string | null; }
export interface DeliberationRequest {
  action: DeliberationAction; target: DeliberationTarget; actor: DeliberationActor;
  purpose: string; rationale: string; localVerdict?: string | null;
  sourceSnapshotHash: string | null; decidedAt: string; expiresAt?: string | null;
  scope?: DeliberationScope | null; rawSource?: string | null; cancelled?: boolean;
  failure?: { code: DeliberationFailureCode; detail: string } | null;
  previous?: DeliberationPrevious | null; supersedes?: string | null;
}
export interface DeliberationRecord {
  id: string; action: DeliberationAction; status: DeliberationStatus;
  reason: string | null; failureCode: DeliberationFailureCode | null;
  actor: DeliberationActor; purpose: string; rationale: string;
  decidedAt: string; recordedAt: string; expiresAt: string | null;
  scope: DeliberationScope; target: RecordedDeliberationTarget;
  nativeStateAfter: FindingState | null; external: RecordedExternalIdentity;
  localVerdict: string | null; sourceSnapshotHash: string | null;
  rawSource: string | null; redactions: string[]; supersedes: string | null;
}
export interface DeliberatedFinding<T extends { id: string; state: FindingState }> {
  native: T; external: RecordedExternalIdentity | null; deliberation: DeliberationRecord;
}
export interface DeliberationOptions { now?: string; }
/** The local deliberation permission. Default deny; a finding-gate decision is not authorization. */
export interface DeliberationPermission {
  roles: readonly DeliberationRole[]; actions: readonly DeliberationAction[];
  tenants: readonly string[] | null; allowRawSource: boolean; allowPolicyActor: boolean;
}
export interface DeliberationPolicy { permission: DeliberationPermission | null; }
export interface DeliberationPermissionFailure { code: DeliberationFailureCode; field: string; reason: string; }
