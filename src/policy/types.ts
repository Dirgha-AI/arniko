/**
 * The policy vocabulary: what a policy file may say, and the decision it
 * produces.
 *
 * A policy is a declarative gate over one findings document. It is read by
 * `arniko policy check`, which never scans: the document is the input, so the
 * same policy can judge a scan from a pipeline, an archived report or a
 * pull-request comparison.
 *
 * Three exit codes, and the third is the point:
 *
 *   0  pass: every gate the policy declares was evaluated and none tripped
 *   1  violation: at least one finding crossed a gate
 *   2  error: the policy, the baseline, the ignore file or a required snapshot
 *      could not be read, so no verdict is possible
 *
 * `2` is fail-closed. A gate that cannot be evaluated is never a pass: a
 * missing policy file or a stale KEV snapshot must not turn a build green.
 * This is the same principle as `arniko scan`'s exit contract, with `2`
 * naming a configuration error rather than an inconclusive scan.
 */

import type { LicensePolicyDecision, LicensePolicySection } from '../compliance/license/policy.js';
import type { FindingState, Severity } from '../contract/types.js';
import type { FeedId } from '../feeds/types.js';
import type { BaselineComparison } from './baseline.js';
import type { PrioritizedFinding } from './prioritize.js';
import type { SnapshotReport } from './snapshots.js';

/** The policy file's schema string. A consumer gates on this, so a bump is breaking. */
export const POLICY_SCHEMA = 'arniko.policy/1';

/** The decision report's schema string. */
export const POLICY_DECISION_SCHEMA = 'arniko.policy-decision/1';

/** The licence decision's schema string. */
export const POLICY_LICENSE_DECISION_SCHEMA = 'arniko.policy-license-decision/1';

/** The ignore file's schema string. */
export const IGNORE_SCHEMA = 'arniko.ignore/1';

/** The documented exit codes. */
export const POLICY_EXIT = {
  pass: 0,
  violation: 1,
  error: 2,
} as const;

export type PolicyExitCode = (typeof POLICY_EXIT)[keyof typeof POLICY_EXIT];

/**
 * One fail-on rule: a state and a severity floor.
 *
 * A rule with no state counts the gating states, the same set `--fail-on`
 * counts. A rule with a state counts exactly that state, so a policy can name
 * `unreachable` if it really wants to.
 */
export interface PolicyRule {
  state?: FindingState;
  /** The floor. Defaults to `info`, which is every severity. */
  severity?: Severity;
  /** Restricts the rule to findings under this path glob. */
  path?: string;
}

/**
 * A per-path override.
 *
 * Exceptions are read in file order and the last matching one wins for each
 * field it sets. A field an exception omits keeps the policy's value, so a
 * path can narrow the severity ceiling without also turning the new-only gate
 * off. `maxSeverity: null` removes the ceiling for that path.
 */
export interface PathException {
  path: string;
  maxSeverity?: Severity | null;
  failOnNew?: boolean;
  /** Excludes matching findings, counted apart like every other ignore. */
  ignore?: boolean;
  /** Required when `ignore` is true: an exclusion has a reason or it is not one. */
  reason?: string;
}

/**
 * A parsed policy file.
 *
 * Every field has a default, so a policy may state only what it means. The
 * defaults are deliberately permissive on findings and strict on snapshots: a
 * policy with no gates passes, and a policy that asks for fresh feeds gets
 * them or an error.
 */
export interface Policy {
  schema: typeof POLICY_SCHEMA;
  /** Any unsuppressed finding above this severity is a violation. Null: no ceiling. */
  maxSeverity: Severity | null;
  failOn: PolicyRule[];
  /** Any unsuppressed finding not covered by the baseline is a violation. Needs a baseline. */
  failOnNew: boolean;
  /** Feeds that must be fresh. A missing or stale one is exit 2, not a warning. */
  requireFreshSnapshots: FeedId[];
  /** Per-feed freshness window, in hours, overriding the feed layer's default. */
  snapshotMaxAgeHours: Partial<Record<FeedId, number>>;
  pathExceptions: PathException[];
  /** Baseline path recorded in the policy. A CLI `--baseline` overrides it. */
  baseline: string | null;
  /** Ignore-file path recorded in the policy. A CLI `--ignore` overrides it. */
  ignore: string | null;
  /**
   * The licence gate, as one more section of the same document. Null when the
   * policy states none, which is every `arniko.policy/1` file written before
   * the section existed: those still validate and still gate findings exactly
   * as they did.
   */
  licenses: LicensePolicySection | null;
}

/** A policy file or a field in it that cannot be used. */
export class PolicyFileError extends Error {
  readonly issues: string[];

  constructor(path: string, issues: string[]) {
    super(`the policy at ${path} cannot be used:\n- ${issues.join('\n- ')}`);
    this.name = 'PolicyFileError';
    this.issues = issues;
  }
}

/** One reason a decision could not be reached, or a gate that tripped. */
export interface PolicyProblem {
  code: 'policy' | 'baseline' | 'ignore' | 'snapshot' | 'input';
  detail: string;
}

/** A finding that crossed a gate, with the gate named. */
export interface PolicyViolation {
  findingId: string;
  code: 'max_severity' | 'fail_on' | 'new_finding';
  severity: Severity;
  state: FindingState;
  rule: string | null;
  file: string | null;
  line: number | null;
  detail: string;
}

/** Per-severity counts over the findings the gates could act on. */
export interface PolicyCounts {
  findings: number;
  /** Excluded in the document by a baseline, an inline comment or a VEX statement. */
  suppressed: number;
  /** Excluded by the ignore file or a path exception. Counted, never dropped. */
  ignored: number;
  actionable: number;
  /** Actionable findings the baseline covers. */
  known: number;
  /** Actionable findings the baseline does not cover. 0 when no baseline was read. */
  new: number;
  violations: number;
  bySeverity: Record<Severity, number>;
}

/** One exclusion a reader can trace: which rule, over which finding, until when. */
export interface IgnoreSummary {
  findingId: string;
  ruleId: string;
  source: string;
  reason: string;
  expires: string | null;
}

/** The whole answer: what was judged, what was excluded, what tripped. */
export interface PolicyDecision {
  schema: typeof POLICY_DECISION_SCHEMA;
  exitCode: PolicyExitCode;
  outcome: 'pass' | 'violation' | 'error';
  evaluatedAt: string;
  policyPath: string | null;
  baselinePath: string | null;
  ignorePath: string | null;
  counts: PolicyCounts;
  violations: PolicyViolation[];
  errors: PolicyProblem[];
  warnings: string[];
  /** Always all three feeds, in `kev`, `epss`, `nvd` order. */
  snapshots: SnapshotReport[];
  baseline: BaselineComparison | null;
  /** Active ignore matches, including path-exception ignores. */
  ignored: IgnoreSummary[];
  /** Rules that matched but have expired. Their findings are actionable again. */
  expired: IgnoreSummary[];
  unmatchedIgnores: string[];
  /** Most urgent first, deterministically ordered, each with its factors. */
  prioritized: PrioritizedFinding[];
}

/**
 * The licence gate's outcome, named the way a reader reads it.
 *
 * `allow`, `review` and `deny` are per component. This is per decision:
 *
 *   pass   every judged component was allowed
 *   warn   at least one component is in review (or denied where the policy does
 *          not gate it, such as a dev-only denial without `failOnDev`), and the
 *          gate itself does not fail
 *   fail   a component is denied, or is in review and `failOnReview` is set
 *   error  the licence report, the policy or a required input could not be read
 *
 * The exit code is still the licence gate's 0/1/2 contract, so `warn` exits 0.
 * A warning is a decision a reader can see, not a hidden one: the per-component
 * outcomes and their reasons travel with the decision.
 */
export type PolicyLicenseStatus = 'pass' | 'warn' | 'fail' | 'error';

/**
 * The decision `arniko licenses` reads when it is given a policy file.
 *
 * It is the licence policy's own decision, with the status vocabulary above and
 * the section it came from recorded. The engine produces it; the command prints
 * it and returns its exit code, so the two cannot disagree about a component.
 */
export interface PolicyLicenseDecision extends Omit<LicensePolicyDecision, 'schema'> {
  schema: typeof POLICY_LICENSE_DECISION_SCHEMA;
  status: PolicyLicenseStatus;
  /** `${policyPath}#licenses` for a unified policy, or the standalone file's path. */
  sectionPath: string | null;
}
