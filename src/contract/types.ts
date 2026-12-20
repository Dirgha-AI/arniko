/**
 * The data contract: `arniko.findings/2` as written today, and
 * `arniko.findings/3`, hand-written beside it.
 *
 * These types are the TypeScript half of `schema/findings-2.schema.json` and
 * `schema/findings-3.schema.json` and are kept in step with them by
 * `tests/contract/schema-types.test.ts` (major 2) and
 * `tests/contract/findings-3.test.ts` (major 3), which validate the same
 * fixtures against both. The schema is what a consumer validates against;
 * these types are what the code compiles against. Neither is allowed to
 * describe a document the other rejects.
 *
 * Major 3 is additive and discriminated, never a silent mutation of major 2:
 * `normaliseScan` still writes /2, `ContractDocument` still names /2, and a
 * /3 document is a distinct type (`ContractDocumentV3`) that a reader selects
 * on `schema_version` (see `readContractDocument` in validate.ts). /2
 * documents keep validating and rendering exactly as before.
 *
 * Two rules shape the types and are why some of them look repetitive:
 *
 * 1. A state carries the evidence that state requires. `reachable` cannot be
 *    written without a path, `exploitable` without executable proof or an
 *    oracle's dynamic evidence, `unreachable` without a completed analysis,
 *    `not_applicable` without the excluding rule, and `unknown` without the
 *    reason. The union below makes an unsupported claim uncompilable, and the
 *    schema's `allOf` makes it unparseable.
 * 2. Nothing here is written by a model. Judges annotate a finding; the state
 *    comes from the deterministic layer, or from an oracle's executed evidence.
 */

import type { DynamicEvidence } from '../oracle/types.js';

export type { DynamicEvidence };

/** Where the schema lives. A major bump is a breaking change. */
/**
 * The contract's identifier. A URN, not a URL, because no host Arniko controls
 * serves the schema: `arniko.dev` is not delegated, and a document that stamped
 * a URL under it was stamping an address that does not resolve. The canonical
 * bytes are `schema/findings-2.schema.json` in the package, and a running Arniko
 * serves them at `GET /schema/findings/2.json`.
 */
export const CONTRACT_SCHEMA_URI = 'urn:arniko:findings:2';

/** The contract's own version string, as written into each document. */
export const CONTRACT_VERSION = 'arniko.findings/2';

/** Major 3's identifier, same URN rule as major 2 (see ADR-0013). */
export const CONTRACT_V3_SCHEMA_URI = 'urn:arniko:findings:3';

/** Major 3's version string, as written into each /3 document. */
export const CONTRACT_V3_VERSION = 'arniko.findings/3';

/**
 * The major-3 discriminator: a plain number a reader switches on, so picking a
 * validator never means parsing a URN. Present only on /3 documents; it must
 * agree with `$schema` and `schema`, and the validator rejects disagreement.
 */
export const CONTRACT_V3_SCHEMA_VERSION = 3;

export const FINDING_STATES = [
  'exploitable',
  'reachable',
  'present',
  'unreachable',
  'not_applicable',
  'unknown',
] as const;

/**
 * The finite vocabulary that makes the product honest.
 *
 * `unknown` is never folded into `unreachable`, and nothing is ever called
 * "clean": the only honest sentence is "no findings in the analysed subset",
 * with the subset named.
 */
export type FindingState = (typeof FINDING_STATES)[number];

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ['low', 'medium', 'high'] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const SCANNER_STATUSES = ['completed', 'skipped', 'failed'] as const;
export type ScannerStatus = (typeof SCANNER_STATUSES)[number];

/** Why a skipped scanner never ran. Finite so a consumer can branch on it. */
export const SKIP_REASONS = [
  'binary_missing',
  'version_unsupported',
  'service_unavailable',
  'unsupported_target',
  'policy_excluded',
] as const;
export type SkipReason = (typeof SKIP_REASONS)[number];

/**
 * How a failed scanner stopped.
 *
 * `service_unavailable` is a run whose endpoint was configured and never
 * answered: the check did not happen, which is not a low score and not a clean
 * result. It is the same word the skip vocabulary uses for the same fact.
 */
export const FAILURE_KINDS = [
  'timeout',
  'exit_nonzero',
  'parse_error',
  'crash',
  'service_unavailable',
  'version_unverified',
  'internal',
] as const;
export type FailureKind = (typeof FAILURE_KINDS)[number];

export const CITATION_KINDS = [
  'executable_proof',
  'graph_path',
  'graph_analysis',
  'graph_node',
  'file_line',
  'scanner_output',
  /**
   * A finding with no file and line, whose state is `present` because
   * reachability is not applicable to it rather than because it was not
   * analysed. A package advisory, an IaC misconfiguration, a secret in a
   * manifest: the vulnerable thing is present where the scanner found it, and no
   * code-path claim is made or implied.
   */
  'presence_without_location',
  'exclusion_rule',
  'unanalysed',
] as const;
export type CitationKind = (typeof CITATION_KINDS)[number];

/** The resolution rule that produced a verdict. */
export const JUDGEMENT_RULES = [
  'executable_proof',
  'j0_veto',
  'graph_reachable',
  'graph_reachable_inferred',
  'exclusion_rule',
  'scanner_reported',
  'unanalysed',
] as const;
export type JudgementRule = (typeof JUDGEMENT_RULES)[number];

/** Why a judge's vote was discarded rather than down-weighted. */
export const DISCARD_REASONS = ['no_citation', 'exploitable_without_proof', 'judge_failed'] as const;
export type DiscardReason = (typeof DISCARD_REASONS)[number];

/**
 * How a finding was excluded from the actionable set.
 *
 * `baseline` is a person accepting a known finding. `inline` is a comment in the
 * source at the finding. `vex` is a VEX statement refuting it, and only a `vex`
 * suppression changes the finding's state, because a refuted claim is no longer
 * a claim rather than an accepted one.
 */
export const SUPPRESSION_KINDS = ['baseline', 'inline', 'vex'] as const;
export type SuppressionKind = (typeof SUPPRESSION_KINDS)[number];

/** `sha256:<64 hex chars>`. */
export type Digest = string;

export interface Citation {
  kind: CitationKind;
  /** A proof id, graph node id, analysis id, `file:line`, excluding rule id, or reason code. */
  ref: string;
}

/**
 * How an edge into a hop was resolved. `static` is the graph reading the code;
 * `inferred` is a binder proposing the edge and the graph then walking it.
 */
export type Inference = 'static' | 'inferred';

export interface PathHop {
  qualifiedName: string;
  file: string;
  line: number;
  column?: number | null;
  inference: Inference;
  /** The binding an inferred hop depends on. Null for a static hop. */
  bindingId: string | null;
}

/** Ordered hops from entry point to sink. */
export interface FindingPath {
  hops: PathHop[];
  /** True only when the last hop is the sink the rule names. */
  sinkConfirmed: boolean;
  /** How many hops depend on a binder's proposal. */
  inferredEdges: number;
}

/**
 * A call edge a binder proposed for an unresolved call site.
 *
 * A binder is not a judge. It writes edges, never opinions or verdicts: the
 * deterministic graph must still find a path through the edge before any
 * finding's state changes, and the route records which hops came from a
 * proposal.
 */
export interface Binding {
  /** `bind_` and 16 hex characters, derived from the call site and the target. */
  id: string;
  callSite: { qualifiedName: string | null; file: string; line: number };
  /** How many bindings the call site could have resolved to. */
  candidatesConsidered: number;
  selected: { qualifiedName: string; file: string; line: number };
  proposer: { id: string; version: string; promptHash: Digest; responseHash: Digest };
  /** `proposed`: an assertion. `verified`: something executed and confirmed it. */
  status: 'proposed' | 'verified';
}

export interface BinderSummary {
  id: string;
  kind: 'model';
  version: string;
  promptHash: Digest;
}

export interface FindingLocation {
  file: string;
  line: number | null;
  column: number | null;
}

/**
 * Which rule set a finding's detection came from.
 *
 * A finding is a rule firing, so this records whose rule, under which licence.
 * `redistributable` answers whether Arniko may ship those rules and
 * `commercialUse` whether a customer may use them at all, which are the two
 * questions a legal review asks per detection and neither of which can be
 * answered from the aggregate. `null` means the scanner applies no rules —
 * a dependency scanner reports a package, not a rule — and never means unknown.
 */
export interface RuleProvenance {
  /** The rule-source registry id: `arniko-core`, `semgrep-secrets`, … */
  id: string;
  /** Who authored the rule's expression. */
  origin: 'first-party' | 'registry' | 'operator';
  /** The SPDX expression covering the rules. */
  licence: string;
  /** Whether Arniko may redistribute these rules with its own package. */
  redistributable: boolean;
  /** Whether a customer may use them as part of their own commercial work. */
  commercialUse: boolean;
  /** The `--config` locator the rule arrived through. */
  ref: string;
}

import type { RulePackRecord, RuleUsage } from '../types/index.js';

export type { RulePackRecord, RuleUsage };

export interface JudgeSummary {
  id: string;
  kind: 'deterministic' | 'model';
  version: string;
  promptHash: Digest;
}

export interface JudgeRecord extends JudgeSummary {
  /** Digest of the judge's raw response. */
  responseHash: Digest;
  verdict: FindingState;
  confidence: Confidence;
  evidence: Citation[];
  discarded: boolean;
  discardedReason: DiscardReason | null;
}

export interface ModelOpinion {
  /**
   * How the model layer resolved, independently of `state`: `none` (nothing
   * counted), `unanimous` (every vote matched the deterministic verdict),
   * `majority`, `lowered` (rule 3 took the lower), `capped` (a claim above the
   * evidence, capped by rule 2) or `tie` (rule 4: unknown).
   */
  agreement: 'none' | 'unanimous' | 'majority' | 'lowered' | 'capped' | 'tie';
  /** Null when no model judge ran. Never overrides `state`. */
  verdict: FindingState | null;
  dissent: string[];
}

export interface Disagreement {
  verdict: FindingState;
  judges: string[];
}

export interface Judgement {
  /** Identical to the finding's `state`. */
  verdict: FindingState;
  confidence: Confidence;
  rule: JudgementRule;
  evidence: Citation[];
  model: ModelOpinion;
  disagreement: Disagreement | null;
  judges: JudgeRecord[];
}

/**
 * The record that keeps an excluded finding visible.
 *
 * A suppressed finding stays in the document with this attached. It is never
 * removed and never recounted silently: the state, the severity and the reason
 * a person accepted it all travel together, so a reader who adds up the
 * findings gets the number that were found, not the number that survived a
 * filter.
 */
export interface FindingSuppression {
  kind: SuppressionKind;
  /**
   * The exact rule that excluded it: `<baseline path>#<entry id>`, the comment's
   * `file:line`, or `vex:<document id>/<statement index>`.
   */
  source: string;
  /** Why. Required, and never empty: an exclusion without a reason is not recorded. */
  reason: string;
  /** Who accepted it. Null when the source does not name anyone. */
  acceptedBy: string | null;
  /**
   * ISO 8601 instant the exclusion took effect: the acceptance date for a
   * baseline entry, the scan that observed the comment for an inline one, the
   * statement's own timestamp for a VEX document.
   */
  recordedAt: string;
  /** ISO 8601 timestamp after which the entry stops applying. Null for never. */
  expires: string | null;
}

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

interface FindingBase {
  /** `fnd_` and 16 hex characters, derived from content, stable across runs. */
  id: string;
  scanner: string;
  rule: string | null;
  severity: Severity;
  title: string;
  message: string;
  location: FindingLocation | null;
  path: FindingPath | null;
  /** Redacted. A matched secret value never enters the contract. */
  excerpt: string | null;
  remediation: string | null;
  cwe: string | null;
  owasp: string | null;
  category: string | null;
  ruleSource: RuleProvenance | null;
  /**
   * Every rule source that claimed this finding, sorted by id.
   *
   * Two packs that ship the same rule id report the same match twice; the
   * adapter keeps one finding and lists both here, so a legal review still sees
   * every licence that applies. `ruleSource` is the first entry and the one
   * record a consumer that predates this field reads.
   */
  ruleSources?: RuleProvenance[] | null;
  /**
   * Fix suggestions, as data only. Optional and additive inside findings/2: a
   * document written before this field existed still validates, and absence
   * means the producer recorded no fix data rather than "no fix exists".
   */
  fixes?: FindingFix[] | null;
  judgement: Judgement;
  /** Set when a baseline, an inline comment or a VEX statement excluded this finding. */
  suppression: FindingSuppression | null;
  /**
   * Oracle evidence recorded by an engagement (major 3). Optional so a /2
   * finding — which cannot carry it under `findings-2.schema.json` — is the
   * same type with the field absent, never a different shape per reader.
   */
  evidence?: FindingEvidence | null;
  /** The engagement step that produced this finding (major 3). Absent on a scan of a tree. */
  engagement?: FindingEngagement | null;
}

/** Demonstrated with executable proof (the major-2 executed check). */
export interface ExploitableFinding extends FindingBase {
  state: 'exploitable';
  stateSupport: { kind: 'executable_proof'; ref: string };
}

/**
 * Demonstrated by an oracle that executed against a target (major 3).
 *
 * The second arm of the `exploitable` invariant, beside - never instead of -
 * the first: either an executed check (`ExploitableFinding`) or dynamic
 * evidence with at least one transcript and its digest, and `never neither`.
 * `stateSupport` stays a citation (a reader that predates this variant still
 * finds one), but the proof the state rests on is `evidence.dynamic`, which
 * this variant makes required and unnullable.
 */
export interface DynamicExploitableFinding extends Omit<FindingBase, 'evidence'> {
  state: 'exploitable';
  stateSupport: Citation;
  evidence: FindingEvidence;
}

/** Attacker-controlled input reaches the sink, with a recorded path. */
export interface ReachableFinding extends FindingBase {
  state: 'reachable';
  path: FindingPath;
  stateSupport: { kind: 'graph_path'; ref: string };
}

/**
 * Confirmed in what was scanned, with no code-path claim either way.
 *
 * Two cases share the state and the kind tells them apart. `scanner_output`: a
 * scanner reported it and reachability was not determined. `presence_without_location`:
 * the finding has no file and line, so reachability is not applicable — the
 * vulnerable package, image layer or manifest entry is present, and nothing about
 * a route through the code is claimed or implied.
 */
export interface PresentFinding extends FindingBase {
  state: 'present';
  stateSupport: { kind: 'scanner_output' | 'presence_without_location'; ref: string };
}

/** Analysed and no path exists. */
export interface UnreachableFinding extends FindingBase {
  state: 'unreachable';
  path: null;
  stateSupport: { kind: 'graph_analysis'; ref: string };
}

/** Excluded by the named rule. */
export interface NotApplicableFinding extends FindingBase {
  state: 'not_applicable';
  stateSupport: { kind: 'exclusion_rule'; ref: string };
}

/** Could not be analysed, with the reason recorded. */
export interface UnknownFinding extends FindingBase {
  state: 'unknown';
  stateSupport: { kind: 'unanalysed'; ref: string };
}

export type ContractFinding =
  | ExploitableFinding
  | DynamicExploitableFinding
  | ReachableFinding
  | PresentFinding
  | UnreachableFinding
  | NotApplicableFinding
  | UnknownFinding;

export interface ScannerEntry {
  id: string;
  version: string | null;
  status: ScannerStatus;
  skipReason: SkipReason | null;
  failureKind: FailureKind | null;
  /** The scanner's own explanation. Required when it did not complete. */
  reason: string | null;
  durationMs: number | null;
  findings: number;
}

/**
 * Why a source file was not analysed. Finite, so a sector report can total the
 * files an analysis did not see instead of inferring silence from a short list.
 */
export const UNANALYSED_REASONS = [
  'analysis_not_run',
  'language_not_modelled',
  'parse_failure',
  'excluded',
] as const;
export type UnanalysedReason = (typeof UNANALYSED_REASONS)[number];

/** Source files that share a reason for not being analysed. */
export interface UnanalysedFiles {
  reason: UnanalysedReason;
  /** Repo-relative paths, sorted. An excluded directory appears as one `dir/` entry. */
  files: string[];
  /** Files this group accounts for; larger than `files.length` when a directory was excluded whole. */
  count: number;
}

/**
 * What the code analysis did with the source files it saw.
 *
 * The point of the record is the negative half: a report that names 11 indexed
 * files and stops reads as "nothing else was there", and the file it silently
 * skipped is the one that mattered. Every source file the analysis saw is in
 * either `indexed` or one group of `notAnalysed`, and the two add up to `seen`.
 */
/**
 * What the code analysis itself did. Its own record, once per document, so a
 * graph that could not open is reported here rather than repeated on every
 * finding — and so a reader cannot mistake a broken analysis for a completed one.
 */
export interface GraphCoverage {
  /** `ready`: it ran. `failed`: it was asked and could not. `off`: nobody asked. `idle`: nothing needed it. */
  status: 'ready' | 'failed' | 'off' | 'idle';
  /** The failure, in the analysis's own words, when `status` is `failed`. */
  reason: string | null;
}

export interface AnalysisCoverage {
  seen: number;
  indexed: number;
  notAnalysed: UnanalysedFiles[];
  graph: GraphCoverage;
}

/**
 * What happened to one security capability in a scan.
 *
 * `ran_clean` is only legal when every contributing scanner completed. A
 * capability with any contributor that did not run is never `ran_clean` and
 * never `findings`-free clean: it is `partial`, a skip status, or `error`.
 * `findings` means evidence was produced even if another contributor was
 * missing; `complete` still stays false until every contributor ran.
 */
export const CAPABILITY_STATUSES = [
  'ran_clean',
  'findings',
  'partial',
  'binary_missing',
  'binary_corrupt',
  'version_unsupported',
  'error',
  'skipped_by_config',
  'offline_db_stale',
  'unsupported',
  'not_applicable',
] as const;
export type CapabilityStatus = (typeof CAPABILITY_STATUSES)[number];

export interface CapabilityCoverage {
  /** A capability id from the registry, or an unmapped scanner id (status `unsupported`). */
  id: string;
  status: CapabilityStatus;
  /** Scanner ids that contributed to (or were asked for) this capability, sorted. */
  scanners: string[];
  /** Whether this capability is required by default when the scan was not narrowed. */
  required: boolean;
  /** Deterministic explanation for a non-clean status; null for ran_clean/findings. */
  reason: string | null;
}

export interface Coverage {
  requested: number;
  completed: number;
  skipped: number;
  failed: number;
  skippedScanners: string[];
  failedScanners: string[];
  /**
   * Findings the code analysis was never asked about because they carry no file
   * and line. Reachability is not applicable to them, which is a different
   * statement from "not analysed" and is counted apart: a reader has to be able
   * to tell "the code said nothing about this" from "this is not about code".
   */
  notLocated: number;
  /**
   * The code analysis's file coverage. Null only for a document built without
   * one at all (such as a projection with no tree to walk).
   */
  analysis: AnalysisCoverage | null;
  /**
   * Per-capability outcomes for the scanners that were requested. Optional so
   * documents written before this block existed still validate; an absent
   * block is never read as clean (`scanVerdict` returns inconclusive).
   */
  capabilities?: CapabilityCoverage[];
  /** Capability ids in scope for this scan, sorted. */
  inScope?: string[];
  /** True only when every in-scope capability is `ran_clean` or `findings`. */
  complete?: boolean;
  /** In-scope capability ids that did not verify, sorted. */
  unverified?: string[];
}

/** Where a set of exclusion rules came from, and how many rules it carried. */
export interface SuppressionSource {
  kind: 'baseline' | 'vex';
  path: string;
  /** Rules the source carried. Zero is legal: an empty baseline excludes nothing. */
  rules: number;
}

/**
 * A rule that matched something but was not applied, and why: an expired
 * baseline entry, a comment with no reason, a VEX statement about a product
 * that is not this one. Named so a reader can see the machinery did not apply
 * something quietly.
 */
export interface IgnoredSuppression {
  kind: SuppressionKind;
  source: string;
  /** The finding the rule would have covered, when the rule matched one. */
  findingId: string | null;
  reason: string;
}

/**
 * The suppression accounting. `total` always equals the number of findings that
 * carry a `suppression`, so a consumer adding up the findings and the
 * suppressions cannot disagree with the document.
 */
export interface Suppressions {
  total: number;
  baseline: number;
  inline: number;
  vex: number;
  sources: SuppressionSource[];
  ignored: IgnoredSuppression[];
}

export type SeverityCounts = Record<Severity, number> & { total: number };
export type StateCounts = Record<FindingState, number>;

export interface ScanRecord {
  id: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  /**
   * What was scanned.
   *
   * `path` is something on disk and `image` a container image reference. `value`
   * is the identifier the caller gave; `digest` is the image's resolved
   * identity, because a tag is mutable and a result that names only a tag
   * cannot be reproduced. Null whenever the caller knows no digest.
   */
  target: { kind: 'path' | 'image' | 'unknown'; value: string | null; digest?: string | null };
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
  error: string | null;
}

export interface EngineRecord {
  name: 'arniko';
  version: string;
  contract: typeof CONTRACT_VERSION;
  /** Every judge registered for this run. Empty is valid: the protocol works with none. */
  judges: JudgeSummary[];
  /** Every binder registered for this run. Empty means every hop was resolved statically. */
  binders: BinderSummary[];
}

/** Arniko's weighted severity: a triage aid, never evidence. */
export interface Risk {
  score: number;
  level: Severity | 'none';
  /** Findings counted per severity, as `scoreScan` reports them. */
  counts: Record<Severity, number>;
}

/** The two things a policy rule may do. Nothing else is offered until needed. */
export const POLICY_ACTIONS = ['suppress', 'escalate'] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

/** One rule that matched, and how many findings it touched. */
export interface PolicyApplication {
  ruleId: string;
  action: PolicyAction;
  matched: number;
}

/**
 * What the scan's policy did, recorded so a filtered scan cannot read as a
 * narrow one.
 *
 * A `suppress` rule removes the finding from `findings` entirely, so without
 * this block a scan whose rules dropped forty findings produces a document
 * identical to a scan that only ever found the remainder — the same silent
 * narrowing the contract forbids, reached by configuration instead of by a
 * parser. `escalated` does the same job for severities a rule raised: a finding
 * whose severity is not the scanner's own needs the rule that changed it.
 */
export interface PolicySummary {
  /** Sorted by rule id, so the document stays byte-identical across runs. */
  rules: PolicyApplication[];
  /** Findings a rule removed. Not in `findings`, and counted here. */
  suppressed: number;
  /** Findings whose severity a rule raised. Still in `findings`. */
  escalated: number;
}

/** The empty accounting, for a document that carries none. */
export const EMPTY_SUPPRESSIONS: Suppressions = {
  total: 0,
  baseline: 0,
  inline: 0,
  vex: 0,
  sources: [],
  ignored: [],
};

/** The document's suppression accounting, or the empty one when it has none. */
export function suppressionsOf(document: { suppressions?: Suppressions }): Suppressions {
  return document.suppressions ?? EMPTY_SUPPRESSIONS;
}

export interface ContractDocument {
  $schema: typeof CONTRACT_SCHEMA_URI;
  schema: typeof CONTRACT_VERSION;
  engine: EngineRecord;
  scan: ScanRecord;
  scanners: ScannerEntry[];
  coverage: Coverage;
  summary: SeverityCounts;
  states: StateCounts;
  /**
   * What a baseline, the source and a VEX document excluded, and what they
   * refused to. Optional because the schema made it optional: a document written
   * before the field existed is still a valid document, so every consumer reads
   * it through `suppressionsOf` rather than dereferencing it.
   */
  suppressions?: Suppressions;
  /** Optional: a caller may hold no score. Derived from the findings only. */
  risk?: Risk | null;
  /** What a rules file did to this scan. Null when no rule matched. */
  policy?: PolicySummary | null;
  /** Edges a binder proposed and the graph then walked, sorted by id. */
  bindings: Binding[];
  /**
   * What the detection rested on: the packs and their versions.
   *
   * Optional because a document written before this field existed still has to
   * validate under `findings/2`. `normaliseScan` always writes it, so absence
   * means a document from an older producer, never a scan with no rules: a
   * consumer that needs the answer over an old document has none, and saying so
   * is better than reading the empty list as fact.
   */
  ruleSets?: RuleUsage;
  findings: ContractFinding[];
}

/**
 * The contract document at major 3: the major-2 document, plus the version
 * discriminator and the optional dynamic-evidence arm of `exploitable`.
 *
 * A /2 document and a /3 document are distinct types on purpose: a reader
 * selects its validator on `schema_version` rather than sniffing fields, and a
 * /3 document cannot be passed where a /2 one is expected without the caller
 * having chosen that path.
 */
export interface ContractDocumentV3
  extends Omit<ContractDocument, '$schema' | 'schema' | 'findings'> {
  $schema: typeof CONTRACT_V3_SCHEMA_URI;
  schema: typeof CONTRACT_V3_VERSION;
  schema_version: typeof CONTRACT_V3_SCHEMA_VERSION;
  findings: ContractFinding[];
}

/** Either major, as read by a consumer that accepts both. */
export type AnyContractDocument = ContractDocument | ContractDocumentV3;
