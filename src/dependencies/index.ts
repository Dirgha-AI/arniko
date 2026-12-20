/**
 * The dependency axis, as one import.
 *
 * `scanDependencies` is the offline path. `updateAdvisoryDatabase` is the only
 * function that touches the network, and it is a separate step an operator runs
 * so a scan can run with no route out at all.
 */

export { scanDependencies, DEFAULT_MAX_AGE_DAYS } from './scan.js';
export { updateAdvisoryDatabase, UpdateError, crc32c, type UpdateOptions, type UpdateSummary } from './database/update.js';
export { buildAdvisoryDatabase, type BuildOptions, type BuildResult, type BuildSource } from './database/build.js';
export { openAdvisoryDatabase, AdvisoryDatabase, type OpenOutcome } from './database/open.js';
export { DEPENDENCY_DB_SCHEMA_VERSION, DEPENDENCY_DB_FILE_NAME, sqliteAvailable } from './database/schema.js';
export { readManifests, ADAPTERS, type ManifestReadResult } from './adapters/index.js';
export {
  queryOsvPackages,
  resolveOsvCacheDir,
  OSV_API_BASE,
  type OsvFetch,
  type OsvQueryOptions,
  type OsvQueryResult,
  type OsvCacheStats,
} from './osv/query.js';
export {
  scanOsvDependencies,
  osvScanFailure,
  type OsvFinding,
  type OsvScanOptions,
  type OsvScanResult,
  type OsvScanStatus,
  type OsvUnknown,
} from './osv/scan.js';
export { matchPackages, type MatchContext, type MatchResult } from './match.js';
export {
  resolveFindingFix,
  resolveFixedVersion,
  satisfiesRange,
  renderRemediation,
  attachFixSuggestions,
  prioritiseFindings,
  acceptanceReferenceFor,
  type FixResolutionOptions,
  type RemediationTemplateInput,
  type UpgradeCatalog,
} from './fixes.js';
export { compareVersions, versionsEqual, isComparable, VersionParseError } from './versions/index.js';
export { evaluateRange, fixVersionsFrom, type OsvRange, type OsvEvent } from './ranges.js';
export { scoreCvssV3, severityFromScore } from './database/cvss.js';
export { parseOsvRecord, canonicalId, type ParsedAdvisory } from './database/osv-record.js';
export { indexZip, readZipEntry, iterateZip, ZipFormatError } from './database/zip.js';
export {
  dependencyScanFindings,
  uncheckedFindings,
  unresolvedFindings,
  toContractFindings,
  DEPENDENCY_SCANNER_ID,
} from './findings.js';
export {
  annotateDependencyReachability,
  type AnnotatedDependencyFinding,
  type DependencyFileReachability,
  type DependencyReachabilityInput,
  type ReachableDependencyFinding,
} from './reachability.js';
export {
  ECOSYSTEMS,
  ECOSYSTEM_SOURCES,
  EXCLUDED_OSV_ECOSYSTEMS,
  normaliseName,
  purlFor,
  type Ecosystem,
  type EcosystemSource,
} from './ecosystems.js';
export type {
  AdapterOutput,
  AdapterReport,
  AdvisoryDatabaseLoader,
  DatabaseAssessment,
  DatabaseState,
  DependencyCoverage,
  DependencyFinding,
  DependencyFindingReachability,
  DependencyFindingReachabilityState,
  DependencyReachabilityState,
  DependencyReachabilityVerdict,
  DependencyScanOptions,
  DependencyScanResult,
  PackageOutcome,
  PackageRef,
  PackageResolution,
  PackageUncheckedReason,
  UnresolvedDependency,
  UnresolvedReason,
} from './types.js';
