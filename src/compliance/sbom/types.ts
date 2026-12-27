/**
 * SBOM inventory: one shape for every ecosystem.
 *
 * A resolver reads one manifest or lockfile and returns packages in this shape
 * or an `UnresolvedPackage` naming what it could not read. The inventory is the
 * union over resolvers, deduplicated by purl, and it is what both emitters
 * (CycloneDX and SPDX) render.
 *
 * Two properties matter more than coverage:
 *
 * - **An unreadable file is a fact in the document, not a silent zero.** Every
 *   file the walk considered appears in `sources` with `read` or `unreadable`
 *   and, when unreadable, the reason and the parser's own message.
 * - **A package whose version the tree does not state is not invented.** It
 *   appears in `unresolved` with the reason, and never in `packages`.
 */

export const ECOSYSTEMS = ['npm', 'pypi', 'golang', 'maven', 'cargo', 'gem', 'composer', 'nuget'] as const;

export type Ecosystem = (typeof ECOSYSTEMS)[number];

export interface SbomHash {
  alg: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512';
  content: string;
}

export interface SbomPackage {
  name: string;
  version: string;
  /** `pkg:type/name@version`, built by the ecosystem's own rules. */
  purl: string;
  ecosystem: Ecosystem;
  /** Declared licences, as written. Empty when the tree states none. */
  licences: string[];
  hashes: SbomHash[];
  scope: 'required' | 'optional' | 'excluded';
  /** purls this package depends on, sorted. */
  dependsOn: string[];
  /** The file the entry was read from, relative to the root. */
  source: string;
  /** The resolver that produced it, so a reader can find the parser. */
  foundBy: string;
}

/**
 * Why a package the tree mentions is not in `packages`.
 *
 * `unpinned_version` is the common one: a manifest that says `requests>=2.0`
 * does not state a version, and an SBOM that wrote `2.0` would be inventing one.
 */
export type UnresolvedReason =
  | 'unpinned_version'
  | 'no_version'
  | 'no_lockfile'
  | 'unreadable_source'
  | 'licence_unread';

export interface UnresolvedPackage {
  name: string;
  version?: string;
  ecosystem: Ecosystem;
  source: string;
  reason: UnresolvedReason;
  /** One sentence a reader can act on. */
  detail: string;
}

export interface SbomSource {
  /** Relative path, with `/` separators. */
  file: string;
  ecosystem: Ecosystem;
  status: 'read' | 'unreadable';
  packages: number;
  /** Why it could not be read, when it could not. */
  detail?: string;
}

export interface SbomRoot {
  name: string;
  version: string;
  purl?: string;
  ecosystem?: Ecosystem;
}

/**
 * What the inventory covered, and what it did not.
 *
 * `complete` is true only when every source was read and no dependency is
 * unresolved. A package whose licence the tree does not state is a known gap,
 * counted in `licencesUnknown` and named in `gaps`, never filled with a guess.
 */
export interface SbomCoverage {
  /** Files the inventory read, and files it could not read. */
  sourcesRead: number;
  sourcesUnreadable: number;
  /** Packages in the document. */
  packages: number;
  /** Dependencies the tree names but does not pin; they are not in the document. */
  unresolved: number;
  /** Packages whose licence the tree does not state. */
  licencesUnknown: number;
  /** True only when every source was read and no dependency is unresolved. */
  complete: boolean;
  /** Every reason the inventory is not complete, or carries a known gap. */
  gaps: string[];
}

export interface SbomInventory {
  root: SbomRoot;
  /** purls the project's own manifests name, when any of them says so. */
  direct: string[];
  packages: SbomPackage[];
  unresolved: UnresolvedPackage[];
  sources: SbomSource[];
  warnings: string[];
  coverage: SbomCoverage;
}

/** What one resolver produced, including the files it looked at. */
export interface ResolverResult {
  packages: SbomPackage[];
  unresolved: UnresolvedPackage[];
  sources: SbomSource[];
  /** The project's own identity, when the manifest states one. */
  root?: SbomRoot;
  /**
   * purls the project's own manifest names as its dependencies.
   *
   * A lockfile's whole graph does not say which edges leave the project, and a
   * consumer needs that answer. Empty when the file cannot state it.
   */
  direct?: string[];
  warnings?: string[];
}
