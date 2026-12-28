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
export {
  resolveAdvisoryDatabasePath,
  defaultDatabasePath,
  bundledSnapshotPath,
  UPDATED_DATABASE_FILE,
  BUNDLED_SNAPSHOT_FILE,
  BUNDLED_CACHE_FILE,
  type DatabaseLocation,
} from './database/locate.js';
export { readManifests, ADAPTERS, type ManifestReadResult, type ManifestDiscoveryOptions } from './adapters/index.js';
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
  excludeDevDependencyFindings,
  DEPENDENCY_SCANNER_ID,
  DEV_DEPENDENCY_EXCLUSION,
} from './findings.js';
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
  DependencyScanOptions,
  DependencyScanResult,
  PackageOutcome,
  PackageRef,
  PackageResolution,
  PackageUncheckedReason,
  UnresolvedDependency,
  UnresolvedReason,
} from './types.js';
