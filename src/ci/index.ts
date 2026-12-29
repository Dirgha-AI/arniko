/**
 * The pull-request check: `arniko ci`.
 *
 * The public surface is the pipeline (`runCi`), the two renderers (comment and
 * summary), and the SARIF projection of a CI result. The pieces in between —
 * census, diff, gate, rules — are exported because each one is a rule about
 * honesty that is worth testing and reusing on its own.
 */

export * from './types.js';
export { buildCiExecutionOutcome, executionFromScan, executionGatePolicy, policyForExecutionOutcome, sourceErrorsFromMetadata } from './execution.js';
export type {
  CiExecutionCode, CiExecutionError, CiExecutionInput, CiExecutionOutcome,
  ExecutionPolicy, ExecutionScan, ExecutionGatePolicy,
} from './execution.js';
export { censusFiles, familiesOf, familiesForScanner, declaredScanners, isExcludedPath } from './census.js';
export {
  diffDocuments,
  classifyAppearance,
  classifyDisappearance,
  matchKey,
  gateCandidates,
  introducedChanges,
  unprovenChanges,
} from './diff.js';
export { applyRulesForCi } from './rules.js';
export { evaluateGate, parseFailOn, formatFailOn } from './gate.js';
export {
  renderCiComment,
  scannerCoverage,
  fileCoverage,
  baseFileCoverage,
  changedCoverage,
  notComparedLines,
} from './comment.js';
export { ciSummary, renderCiSummary, summariseChange, CI_SUMMARY_SCHEMA } from './summary.js';
export { runCi } from './run.js';
export type { CiScan, CiScanOutput, CiScanRequest, CiRequest } from './run.js';
export { scannerDeltas } from './run.js';
export { scanTree, relativeFindings } from './scan.js';
export { openTree, changedPaths, resolveTreeSource, blobId } from './tree.js';
export type { TreeIndex, TreeSource, TreeDelta } from './tree.js';
export type { ScanTreeOptions, ScanTreeResult } from './scan.js';
export { ciSarif } from './sarif.js';
export { generateGitHubAction, generateGitLabCI } from './github-action.js';
export type { GitHubActionOptions } from './github-action.js';
export { TEMPLATE_NAMES, TemplateError, renderTemplate } from './templates/index.js';
export type { RenderedTemplate, TemplateName, TemplateOptions } from './templates/index.js';
