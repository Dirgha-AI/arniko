/**
 * The policy module's public face.
 *
 * `arniko policy check` is the command; everything here is also usable from a
 * pipeline that already has its own CLI, which is why the engine takes parsed
 * values and returns a structured decision rather than printing anything.
 */

export * from './types.js';
export { wildcardMatcher, type PatternOptions } from './pattern.js';
export { IgnoreFileError, matchIgnores, parseIgnore } from './ignore.js';
export type { IgnoreFile, IgnoreMatch, IgnoreOutcome, IgnoreRule } from './ignore.js';
export { FEED_ORDER, checkSnapshots } from './snapshots.js';
export type { SnapshotOutcome, SnapshotReport } from './snapshots.js';
export { baselineFromFindings, compareBaseline } from './baseline.js';
export type { BaselineComparison, BaselineIdentity, SaveBaselineOptions } from './baseline.js';
export { prioritizeFindings } from './prioritize.js';
export type { PrioritizedFinding, PriorityFactor } from './prioritize.js';
export { evaluatePolicy, parsePolicy } from './engine.js';
export type { EvaluateOptions } from './engine.js';
export { evaluateLicenses, readLicensePolicy } from './licenses.js';
export type { EvaluateLicensesOptions, LicensePolicySource } from './licenses.js';
