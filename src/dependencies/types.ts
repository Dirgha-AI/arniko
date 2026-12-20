/**
 * The dependency axis: an offline package-vulnerability matcher.
 *
 * Four parts, deliberately separate so each can fail loudly on its own:
 *
 * - `adapters/` walks manifests and lockfiles and produces package references,
 *   or a named reason why it could not;
 * - `database/` holds the advisory data locally, is built by its own step, and
 *   records where every record came from and when it was read;
 * - `versions/` and `ranges.ts` decide whether a version falls inside an
 *   advisory's affected set, per ecosystem;
 * - `match.ts` joins the two and `scan.ts` turns the join into findings plus the
 *   accounting a reader needs to know what was *not* checked.
 *
 * The rule the whole module is built around: a package is only clean if a fresh
 * advisory database for its ecosystem answered the question. Everything else is
 * `unknown` with a reason that names what was missing.
 */

export type { Ecosystem, EcosystemSource } from './ecosystems.js';

import type { Ecosystem } from './ecosystems.js';
import type { FindingFix } from '../contract/types.js';
import type { OpenOutcome } from './database/open.js';

/**
 * Opens the local advisory database for a scan. Injectable so a caller can
 * supply its own loader — an already-verified bundle, a test double, or a
 * mirror-selected file — without the scan path reaching the network or opening
 * a path the caller did not choose.
 */
export type AdvisoryDatabaseLoader = (path: string | null) => OpenOutcome;

/** Where a manifest or lockfile gave us a package. */
export interface PackageOrigin {
  /** Path relative to the scanned root. */
  file: string;
  /** The line or key that named it, for a reader who wants to check. */
  locator: string;
}

export interface PackageRef {
  ecosystem: Ecosystem;
  /** The name as the lockfile records it. */
  name: string;
  /** Null when the manifest names the package but pins no version. */
  version: string | null;
  purl: string;
  scope: 'runtime' | 'development' | 'optional';
  origin: PackageOrigin;
  /** True when the manifest names this package directly, when the adapter can tell. */
  direct?: boolean;
  /** The range or specifier the manifest declared, when the adapter recorded one. */
  declaredRange?: string | null;
}

/**
 * Why an adapter could not turn a declaration into a package reference.
 *
 * Each value is a decision a reader can act on: a `non_registry` dependency is
 * a local path and will never have an advisory, a `missing_version` one might
 * and so is reported rather than dropped, and `unreadable_lockfile` means the
 * adapter never got to look.
 */
export type UnresolvedReason =
  | 'missing_version'
  | 'non_registry_source'
  | 'unsupported_specifier'
  | 'malformed_entry'
  | 'unreadable_lockfile'
  | 'no_manifest';

export interface UnresolvedDependency {
  ecosystem: Ecosystem;
  name: string | null;
  /** The declaration as written, for the reader to search for. */
  declaration: string;
  reason: UnresolvedReason;
  detail: string;
  origin: PackageOrigin;
}

/** What one adapter managed to read, and what it could not. */
export interface AdapterReport {
  ecosystem: Ecosystem;
  /** Files the adapter recognised as its own, relative to the scanned root. */
  files: string[];
  packages: number;
  unresolved: number;
  /** Set when the adapter found no manifest at all: it did not look, which is not a clean result. */
  reason: string | null;
  /**
   * True when the adapter itself threw. It is separate from `reason` because a
   * crashed adapter reads as "no manifest here" unless something distinguishes
   * them, and the two have opposite meanings downstream.
   */
  failed?: boolean;
}

export interface AdapterOutput {
  packages: PackageRef[];
  unresolved: UnresolvedDependency[];
  report: AdapterReport;
}

/** How one ecosystem's advisory database stood at scan time. */
export type DatabaseState =
  | 'fresh'
  | 'stale'
  | 'missing'
  | 'schema_mismatch'
  | 'unreadable'
  | 'not_redistributable';

export interface DatabaseAssessment {
  ecosystem: Ecosystem;
  state: DatabaseState;
  /** When the records for this ecosystem were read from upstream, ISO-8601. */
  readAt: string | null;
  /** Whole days between the read and the scan, when a read date is known. */
  ageDays: number | null;
  records: number;
  /** Why the state is what it is, in words a report can print. */
  detail: string;
}

/**
 * The three states dependency reachability can report. `unreachable` is only
 * ever produced by a completed analysis of every importing file; anything
 * inconclusive stays `unknown`.
 */
export type DependencyReachabilityState = 'reachable' | 'unreachable' | 'unknown';

/** An annotated reachability verdict carrying its reasoning and provenance. */
export interface DependencyReachabilityVerdict {
  state: DependencyReachabilityState;
  reason: string;
  provenance: string;
}

/**
 * What a dependency finding carries in `reachability`: either the legacy risk
 * state string used by prioritisation, or the structured verdict produced by
 * `annotateDependencyReachability`, which keeps the finding's own state intact.
 */
export type DependencyFindingReachabilityState =
  | 'exploitable'
  | 'reachable'
  | 'present'
  | 'unreachable'
  | 'not_applicable'
  | 'unknown';

/**
 * What a dependency finding carries in `reachability`: either the legacy risk
 * state string used by prioritisation, or the structured verdict produced by
 * `annotateDependencyReachability`, which keeps the finding's own state intact.
 */
export type DependencyFindingReachability =
  | DependencyFindingReachabilityState
  | DependencyReachabilityVerdict;

/** One advisory that a package version falls inside. */
export interface DependencyFinding {
  /** The canonical id: the first CVE alias when the group has one, else the advisory id. */
  id: string;
  /** Every advisory id that contributed, sorted. */
  advisoryIds: string[];
  aliases: string[];
  summary: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  /** How the severity was decided, so a reader can weigh it. */
  severitySource: 'source_label' | 'cvss_v3' | 'alias' | 'none';
  /** The raw label or vector the severity came from. */
  severityBasis: string | null;
  package: {
    ecosystem: Ecosystem;
    name: string;
    version: string;
    purl: string;
  };
  /** Every range that placed the version inside the affected set. */
  matchedRanges: Array<{
    type: 'SEMVER' | 'ECOSYSTEM';
    range: string | null;
    introduced: string | null;
    fixed: string[];
    lastAffected: string | null;
  }>;
  /** Fix versions at or above the installed one, sorted. Empty means the source recorded none. */
  fixedIn: string[];
  references: string[];
  published: string | null;
  modified: string | null;
  /** Where the package came from in the manifest, carried for the fix suggestion. */
  scope?: 'runtime' | 'development' | 'optional';
  origin?: PackageOrigin;
  /** True when the manifest declares the package directly. */
  direct?: boolean;
  /** Manifest range/specifier for a direct dependency, when the adapter read one. */
  declaredRange?: string | null;
  /**
   * Reachability verdict from the analysis layer, when a graph, proof or the
   * dependency import scan has one. A plain state string is the legacy shape
   * read by prioritisation; `annotateDependencyReachability` attaches a
   * structured verdict with its reason and provenance.
   */
  reachability?: DependencyFindingReachability;
  /** Data-only fix suggestion attached by the scan. Never executed. */
  fix?: FindingFix;
}

/**
 * What happened to one package.
 *
 * `clean` is the only outcome that means "a fresh database answered and said
 * no". `unchecked` carries the reason it could not be asked.
 */
export type PackageOutcome =
  | {
      kind: 'matched';
      findings: number;
      /**
       * Advisory ids for this package that could not be evaluated at all. They
       * travel with the match rather than being dropped: a package can be
       * affected by one advisory and undecidable for another, and losing the
       * second is how a known gap becomes an invisible one.
       */
      undetermined?: string[];
    }
  | { kind: 'clean' }
  | { kind: 'unchecked'; reason: PackageUncheckedReason; detail: string };

export type PackageUncheckedReason =
  | 'missing_version'
  | 'no_advisory_database'
  | 'advisory_database_stale'
  | 'advisory_database_schema_mismatch'
  | 'advisory_database_unreadable'
  | 'advisory_range_unsupported'
  | 'version_unparseable';

export interface PackageResolution {
  package: PackageRef;
  outcome: PackageOutcome;
}

export interface DependencyCoverage {
  /** Packages the adapters resolved to a name and version. */
  resolved: number;
  /** Of those, how many a fresh database answered for. */
  checked: number;
  matched: number;
  clean: number;
  unchecked: number;
  /** Declarations the adapters could not resolve at all. */
  unresolved: number;
  /**
   * True only when every resolved package was answered by a fresh database.
   * A false value is not a warning to be buried: it means the run's absence of
   * findings is not evidence of absence.
   */
  complete: boolean;
}

export interface DependencyScanOptions {
  /** Directory holding the manifests and lockfiles. */
  projectPath: string;
  /** The advisory database file. When absent, every ecosystem reads `missing`. */
  databasePath?: string | null;
  /** Loader for the advisory database. Defaults to the local file opener; no network. */
  openDatabase?: AdvisoryDatabaseLoader;
  /** Days after which a database's read date makes it stale. Default 30. */
  maxAgeDays?: number;
  /** The instant to measure freshness against. Defaults to now. */
  now?: Date;
  /** Restricts the scan to these ecosystems; all supported ones otherwise. */
  ecosystems?: Ecosystem[];
  /**
   * Offline list of available versions per package, for intermediate upgrade
   * hops. Keys are `ecosystem:name` or `name`. Absent means the path is the
   * single hop from the installed version to the resolved fixed version.
   */
  upgradeCatalog?: Readonly<Record<string, readonly string[]>>;
}

export interface DependencyScanResult {
  projectPath: string;
  databasePath: string | null;
  /** When the database was built, from its own metadata. */
  databaseBuiltAt: string | null;
  adapters: AdapterReport[];
  databases: DatabaseAssessment[];
  findings: DependencyFinding[];
  resolutions: PackageResolution[];
  unresolved: UnresolvedDependency[];
  coverage: DependencyCoverage;
  /** Facts a reader must know before trusting the absence of findings. */
  warnings: string[];
}
