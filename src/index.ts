/**
 * @dirgha/arniko v0.4.1 — Hybrid Rust + TypeScript AI & Supply-Chain Security Platform
 *
 * Main entry point. Exports all public APIs.
 */

export { ScanOrchestrator, ArnikoOrchestrator } from './orchestrator.js';
export { arnikoMiddleware, SecurityShield } from './middleware/arnikoMiddleware.js';
export type { ShieldConfig, ShieldCheckResult, ShieldResponseFilterResult } from './middleware/arnikoMiddleware.js';
export { createArnikoRoutes, createScanRoutes } from './api/routes.js';
export { createApp, closeHealthPool } from './app.js';
export type { AppDependencies } from './app.js';
export { createLogger, logger, logLevelFromEnv, redactString } from './observability/logger.js';
export type { Logger, LogLevel, LogFields } from './observability/logger.js';
export { MetricsRegistry, Counter, Gauge, Histogram, MAX_SERIES } from './observability/metrics.js';
export { renderMetrics, registry as metricsRegistry } from './observability/instruments.js';
export { describeScanners, summariseScanners, findExecutable } from './observability/scannerHealth.js';
export type { ScannerStatus } from './observability/scannerHealth.js';
export { installGracefulShutdown, shutdownTimeoutFromEnv } from './observability/shutdown.js';
export type { ShutdownHandle, DrainResult } from './observability/shutdown.js';
export { ShuttingDownError } from './orchestrator.js';
export type { OrchestratorStats } from './orchestrator.js';
export { Authenticator, authenticatorFromEnv, DEFAULT_DEVELOPMENT_KEY } from './auth/authenticator.js';
export { requireAuth, getPrincipal } from './auth/middleware.js';
export { canAdminister, canRead, canScan, isRole, ROLES } from './auth/types.js';
export type { ApiEnv, Principal, Role } from './auth/types.js';
export { AuditService, deliberationAuditInput } from './audit/auditService.js';
export type { DeliberationAuditOptions } from './audit/auditService.js';
export {
  generateVexAttestation,
  verifyVexAttestation,
  serializeVexAttestation,
  probeVexEngine,
  isVexEngineAvailable,
  VexEngineUnavailableError,
  VEX_ENGINE_UNAVAILABLE,
} from './vex/index.js';
export type * from './vex/types.js';
export {
  renderReport,
  resolveFormat,
  FORMATS,
  FORMAT_NAMES,
  formatNamesInUse,
} from './exporters/registry.js';
export type { OutputFormat, RenderedReport, FormatDefinition } from './exporters/registry.js';
// The scan gate. `arniko ci` owns the two-document gate with the same names, so
// this one carries a name that says which question it answers.
export { evaluateScanGate, parseFailOnSpec, formatFailOnSpec, GATING_STATES, GateUsageError } from './gates.js';
export type { FailOnSpec, FailOnRule as ScanFailOnRule, GateOptions as ScanGateOptions, GateResult as ScanGateResult } from './gates.js';
export {
  applySuppressions,
  actionable,
  parseBaseline,
  writeBaseline,
  serializeBaseline,
  BASELINE_SCHEMA,
  BaselineError,
  inlineSuppressions,
  parseDirective,
  exclusionLine,
  isSuppressed,
} from './contract/index.js';
export { readVexDocument, VexDocumentError, vexFromContract, serializeVexDocument, EmptyVexError } from './vex/index.js';
export type { VexReading, VexStatement, OpenVexDocument } from './vex/index.js';
export {
  CONTRACT_SCHEMA_URI,
  CONTRACT_VERSION,
  FINDING_STATES,
  SEVERITIES,
  CONFIDENCES,
} from './contract/types.js';
export {
  normaliseScan,
  buildContractDocument,
  assertContractDocument,
  contractIssues,
  ContractValidationError,
  canonicalJson,
  canonicalJsonPretty,
  digest,
  projectForAgents,
  projectFinding,
  sarifFromContract,
  renderTable,
  renderPullRequestComment,
  verdictSentence,
  coverageLine,
  headline,
  findViolations,
  PresentationViolation,
} from './contract/index.js';
export type {
  ContractDocument,
  ContractFinding,
  FindingState,
  Severity,
  Confidence,
  ScannerEntry,
  Coverage,
  Judgement,
  JudgeRecord,
  Citation,
  FindingPath,
  PathHop,
  Binding,
  BinderSummary,
  AgentProjection,
  ProjectedFinding,
  ContractInput,
  ContractFindingInput,
} from './contract/index.js';
// Confidence filtering is public only as supplemental rule-author metadata.
// Native judgement confidence remains a separate contract concept.
export {
  AUTHOR_CONFIDENCES,
  filterFindingsByAuthorConfidence,
} from './triage/confidenceFilter.js';
export type {
  AuthorConfidenceContext,
  AuthorConfidenceContextByFindingId,
  ConfidenceFilterExclusion,
  ConfidenceFilterExclusionCode,
  ConfidenceFilterResult,
} from './triage/confidenceFilter.js';

// Triage: the canonical severity, identity and duplicate relations every
// report surface shares. Pure and offline; no scanner runs here.
export {
  assessSeverity, assessEvidenceBoundary, assessTaintSuppressionLimit, assignStableIds, attachDeliberation, checkDeliberationPermission, deduplicate, deliberate,
  DELIBERATION_ACTIONS, DELIBERATION_FAILURE_CODES, DELIBERATION_ROLES, DELIBERATION_STATUSES, DELIBERATION_TRUSTS,
  estimateFalseMerge, externalDirectiveMatches, filterFindingRules, filterFindingTime, fingerprintFinding, parseCvss, parseExternalComment, severityForScanModel, stableFindingId,
} from './triage/index.js';
export type {
  CanonicalSeverity, CvssResult, DedupMetrics, DeliberatedFinding, DeliberationAction, DeliberationActor,
  DeliberationFailureCode, DeliberationOptions, DeliberationPrevious, DeliberationRecord, DeliberationRequest,
  DeliberationRole, DeliberationScope, DeliberationStatus, DeliberationTarget, DeliberationTrust,
  EvidenceBoundaryAssessment, EvidenceBoundaryObservation, EvidenceBoundaryUnknown,
  EvidenceBoundaryUnknownCode, EvidenceSurface, ExternalCommentLanguage, ExternalDirective,
  ExternalFindingIdentity, FalseMergeEstimate, FindingClass, FindingRuleEntry, FindingRuleExclusion,
  FindingRuleExclusionReason, FindingRuleFilter, FindingRuleFilterResult, FindingTimeAction, FindingTimeEntry,
  FindingTimeExclusion, FindingTimeExclusionReason, FindingTimeFilter, FindingTimeFilterResult,
  FindingTimeWindow, LabelledPair, NativeEvidence, NativeSourceIdentity, RecordedDeliberationTarget,
  RecordedExternalIdentity, SeverityAssessment, TaintPathEvidence, TaintPathFinding, TaintPathHop,
  TaintSourceDirective, TaintSourcePoint, TaintSuppressionAssessment, TaintSuppressionAssessmentResult,
  TaintSuppressionRefusal, TriageFinding, TriageResult, TriagedFinding,
} from './triage/index.js';
export { FINDING_CATEGORIES, filterFindingsByCategory } from './triage/categoryFilter.js';
export type {
  CategoryExclusionReason,
  CategoryFilterExclusion,
  CategoryFilterResult,
  FindingCategory,
  FindingCategoryMetadata,
} from './triage/categoryFilter.js';
export {
  CODE_LIFECYCLES, CODE_LIFECYCLE_SELECTIONS, classifyCodeLifecycle, filterCodeLifecycleFindings,
  type CodeLifecycle, type CodeLifecycleAssessment, type CodeLifecycleExclusion, type CodeLifecycleFilterResult,
  type CodeLifecycleRefContext, type CodeLifecycleRunContext, type CodeLifecycleSelection, type CodeLifecycleTargetContext,
} from './triage/codeLifecycle.js';
export { presentFindings } from './triage/findingPresentation.js';
export type {
  FindingGroup,
  FindingGroupKey,
  FindingGroupSort,
  FindingPresentation,
  FindingPresentationOptions,
} from './triage/findingPresentation.js';
export {
  JudgementProtocol,
  DeterministicJudge,
  resolveJudgement,
  unavailableReachability,
  GRAPH_NOT_AVAILABLE,
  recordBinding,
  bindingsFile,
  isAmbiguous,
} from './judge/index.js';
export type { Binder, BindingsFile, CallTarget, UnresolvedCallSite } from './judge/index.js';
export type {
  Judge,
  JudgeInput,
  JudgeVerdict,
  ReachabilityProvider,
  ReachabilityResult,
} from './judge/index.js';
export {
  SLA_POLICY,
  UNKNOWN_REACHABILITY,
  classify,
  findingRisk,
  fixedReachability,
  readDeploymentInventory,
  scoreScan,
  slaDeadline,
} from './scoring/index.js';
export type {
  DeploymentInventory,
  Factor,
  FindingRisk,
  Provenance,
  ReachabilityVerdict,
  RiskContext,
  ScoringOptions,
  SlaClass,
} from './scoring/index.js';
export { captureReachability, capturedReachability, fromGraphAnswer } from './scoring/reachabilityCapture.js';
export type { ReachabilitySnapshot, StoredReachability } from './scoring/reachabilityCapture.js';
export { estimateCost, measureTarget, measureDiff } from './cost/estimate.js';
export type { CostPreview, CostRange, ToolCost } from './cost/estimate.js';
export { GarakScanner, createGarakScanner } from './scanners/garak.js';
export { OpenGrepScanner, createOpenGrepScanner } from './scanners/opengrep.js';
export { BearerScanner, createBearerScanner } from './scanners/bearer.js';
export { BetterLeaksScanner } from './scanners/betterleaks.js';
export { TruffleHogScanner, createTruffleHogScanner } from './scanners/trufflehog.js';

export type {
  ArnikoConfig,
  ScanRequest,
  ScanResponse,
  ScanResult,
  ScanFinding,
  ScanTarget,
  ScanTool,
  ScanSeverity,
  ScanStatus,
  GarakConfig,
  GarakFinding,
  GarakProbe,
  OpenGrepConfig,
  BearerConfig,
  BetterLeaksConfig,
  OpenGrepFinding,
  TruffleHogConfig,
  TruffleHogFinding,
  ShieldEvent,
  ShieldMetrics,
  RiskScore,
  FindingsResponse,
} from './types/index.js';

// Autofix. A patch, or a recorded reason why there is none. The statuses keep
// "no rule covers this" apart from "the file did not parse", so a caller never
// reads a file nobody opened as a file with nothing to fix. See docs/autofix.md.
export { autofixFindings, AUTOFIX_RECIPES, recipesFor, ruleIdOf, cwesOf } from './autofix/index.js';
export { unifiedDiff } from './autofix/diff.js';
export type {
  AutofixLanguage,
  AutofixOptions,
  AutofixPatch,
  AutofixRecipe,
  AutofixReport,
  AutofixSummary,
  Edit,
  FixOutcome,
  FixStatus,
  RecipeContext,
  RecipeMatch,
} from './autofix/types.js';

// The pull request check. `runCi` is the pipeline; the diff, the gate and the
// census are exported because each one is a rule about honesty worth reusing and
// testing on its own. See docs/ci.md.
export {
  runCi,
  diffDocuments,
  classifyDisappearance,
  evaluateGate,
  parseFailOn,
  formatFailOn,
  censusFiles,
  renderCiComment,
  renderCiSummary,
  ciSummary,
  ciSarif,
  CI_SUMMARY_SCHEMA,
  CI_EXIT,
  CiUsageError,
  buildCiExecutionOutcome,
  executionFromScan,
  executionGatePolicy,
  policyForExecutionOutcome,
  sourceErrorsFromMetadata,
} from './ci/index.js';
export type {
  CiResult,
  CiRequest,
  CiScan,
  FindingChange,
  FindingDiff,
  FileCensus,
  GateResult,
  FailOnRule,
  GateScope,
  ChangedFiles,
  CiExecutionCode,
  CiExecutionError,
  CiExecutionInput,
  CiExecutionOutcome,
  ExecutionPolicy,
  ExecutionScan,
  ExecutionGatePolicy,
} from './ci/index.js';

export {
  FRAMEWORKS,
  FRAMEWORK_LABELS,
  MAPPING_VERSION,
  CONTROL_MAPPINGS,
  controlsFor,
  mapFinding,
  type ControlMapping,
  type Framework,
  type MappedFinding,
} from './compliance/control-mappings.js';
export {
  COMPLIANCE_REPORT_SCHEMA,
  buildComplianceReport,
  renderComplianceMarkdown,
  renderComplianceSummary,
  type ComplianceReport,
  type FrameworkSection,
  type UnmappedFinding,
} from './compliance/audit-report.js';
