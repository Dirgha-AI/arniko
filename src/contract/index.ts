/**
 * The contract's public surface.
 *
 * A consumer either validates a document against `schema/findings-2.schema.json`
 * or imports from here; the two describe the same thing. Surfaces project with
 * `projectForAgents`, `sarifFromContract` and `present.ts` rather than building
 * their own shapes.
 */

export * from './types.js';
export { canonicalJson, canonicalJsonPretty, canonicalise, digest, compareCodeUnits } from './canonical.js';
export {
  buildContractDocument,
  normaliseScan,
  redactExcerpt,
  findingId,
  STATE_URGENCY,
  skipReasonFor,
  failureKindFor,
  type ContractFindingInput,
  type ContractInput,
} from './normalise.js';
export {
  assertContractDocument,
  contractIssues,
  semanticIssues,
  ContractValidationError,
} from './validate.js';
export {
  projectFinding,
  projectForAgents,
  contractPart,
  type AgentProjection,
  type ProjectedFinding,
} from './project.js';
export {
  sarifFromContract,
  sarifRun,
  sarifRuleId,
  complianceFor,
  fixesFromSarif,
  fixesFromSarifResult,
  type SarifDocument,
  type SarifFix,
  type SarifResult,
  type SarifRule,
  type SarifRun,
  type SarifProjectionOptions,
} from './sarif.js';
export {
  BASELINE_SCHEMA,
  BaselineError,
  baselineKey,
  matchBaseline,
  parseBaseline,
  serializeBaseline,
  writeBaseline,
  type Baseline,
  type BaselineEntry,
  type BaselineOutcome,
  type WriteBaselineOptions,
} from './baseline.js';
export { inlineSuppressions, parseDirective, type Directive, type InlineReadOptions } from './inline.js';
export { inlinePlacementSuppressions, type InlinePlacementOptions } from './inlinePlacement.js';
export { applySuppressions, actionable, type SuppressOptions, type VexInput } from './suppress.js';
export {
  STATE_WORDS,
  findViolations,
  assertPresentable,
  PresentationViolation,
  renderPath,
  verdictSentence,
  findingLines,
  headline,
  coverageLine,
  exclusionLine,
  isSuppressed,
  riskLine,
  renderTable,
  renderPullRequestComment,
  type PullRequestCommentOptions,
} from './present.js';
