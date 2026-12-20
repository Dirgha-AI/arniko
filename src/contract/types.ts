/**
 * The engagement step that produced a finding (major 3 only).
 *
 * Snake_case on the wire, deliberately: an engagement is a record another
 * system keys by `mandate_digest` / `step_id`, unlike the camelCase fields
 * Arniko writes for itself. `mandate_digest` is the digest of the canonical
 * mandate that authorised the requests — the same fact a scope verdict of
 * `allow` carries.
 */
export interface FindingEngagement {
  id: string;
  mandate_digest: string;
  step_id: string;
}

/**
 * Evidence that is not a citation: an oracle's recorded run (major 3 only).
 *
 * `DynamicEvidence` is imported from the frozen oracle contract, never
 * redefined here: the schema's `dynamicEvidence` definition mirrors it field
 * for field. Present only when something executed against a target; absence
 * never means "not vulnerable".
 */
export interface FindingEvidence {
  dynamic: DynamicEvidence;
}

/**
 * Whether a finding carries dynamic evidence that could support `exploitable`:
 * at least one transcript and a non-empty transcript digest. The schema
 * enforces the full shape; this is the predicate the semantic validator and
 * honest consumers share.
 */
export function hasDynamicEvidence(finding: { evidence?: FindingEvidence | null }): boolean {
  const dynamic = finding.evidence?.dynamic;
  return (
    !!dynamic &&
    Array.isArray(dynamic.transcripts) &&
    dynamic.transcripts.length >= 1 &&
    typeof dynamic.transcriptDigest === 'string' &&
    dynamic.transcriptDigest.trim().length > 0
  );
}

/**
 * The class of remediation a fix suggestion belongs to.
 *
 * A suggestion is data that a report or dashboard renders. Nothing in Arniko
 * executes it: `upgrade` and `pin` name a version, `remove` names a dependency
 * to drop, `boundary_note` records that no fixed version is available, and
 * `accept_with_justification` points at the deterministic acceptance reference a
 * baseline entry can cite.
 */
export type FixRemediationClass =
  | 'upgrade'
  | 'pin'
  | 'remove'
  | 'boundary_note'
  | 'accept_with_justification';

/** One hop in an upgrade path from the installed version to a fixed one. */
export interface FixUpgradeStep {
  from: string;
  to: string;
  /** Patch, minor or major change as SemVer classifies it; unknown when unorderable. */
  delta: 'patch' | 'minor' | 'major' | 'unknown';
  /** Whether `to` satisfies the manifest range when one was declared, else null. */
  satisfiesDeclaredRange: boolean | null;
}

/**
 * Structured fix data attached to a finding.
 *
 * The fixed version is resolved from the offline advisory data, none of it is
 * executed, and absence of a fix is stated as `fixedVersion: null` rather than
 * guessed. `upgradePath` is a chain of versions with the range check per hop.
 */
export interface FindingFix {
  remediationClass: FixRemediationClass;
  /** Minimum fixed version that closes this finding, or null when none is recorded. */
  fixedVersion: string | null;
  /** The first patched version recorded by the matched advisory range, or null. */
  firstPatched: string | null;
  upgradePath: FixUpgradeStep[];
  /** Deterministic remediation text rendered by reports and the dashboard. */
  remediation: string;
  /** Deterministic reference a baseline or acceptance entry can carry. */
  acceptanceReference: string;
  scope: 'runtime' | 'development' | 'optional';
  devOnly: boolean;
  direct: boolean;
  declaredRange: string | null;
  satisfiesDeclaredRange: boolean | null;
  /** Risk classification reused from the reachability/risk model. */
  priority?: {
    score: number;
    sla: string;
    reachability: string;
  };
}

