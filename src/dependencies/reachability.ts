/**
 * Dependency reachability: does anything in the project import the vulnerable
 * package, and is that importing file reachable?
 *
 * A dependency finding says a package version sits inside an advisory's affected
 * set. It does not say whether the project uses the package. This module adds
 * that second state without touching the finding's own state:
 *
 *   reachable     an importing file exists and the injected predicate reaches it
 *   unreachable   every importing file is unreachable in a completed analysis
 *   unknown       anything else: no predicate, no importer found, any importer
 *                 unknown, a throwing predicate, or an incomplete import scan
 *
 * Absence of a completed analysis is not evidence of unreachability, and no
 * importer found is `unknown`, never `unreachable`.
 */

import { importingFiles, scanImports, type ImportScan } from './imports.js';
import type {
  DependencyFinding,
  DependencyReachabilityState,
  DependencyReachabilityVerdict,
} from './types.js';

export type { DependencyReachabilityState, DependencyReachabilityVerdict } from './types.js';

export type DependencyFileReachability = DependencyReachabilityState;

export interface DependencyReachabilityInput {
  /**
   * Root of the source tree to search for import/require statements. Absent
   * means the import scan did not run, so every finding is `unknown`.
   */
  projectPath?: string;
  /** Injected code-reachability question. Absent leaves every finding `unknown`. */
  isFileReachable?: (file: string) => DependencyFileReachability;
}

/** The minimum a finding must carry to be annotated. */
interface ReachabilityTarget {
  package: { ecosystem: 'npm' | 'PyPI' | 'Go' | 'crates.io'; name: string };
}

export type AnnotatedDependencyFinding<T extends ReachabilityTarget> = Omit<T, 'reachability'> & {
  reachability: DependencyReachabilityVerdict;
};

const PROVENANCE_IMPORT_SCAN = 'dependencies/import-scan';
const PROVENANCE_UNANALYSED = 'dependencies/reachability-not-analysed';

function sample(items: readonly string[], max = 3): string {
  const shown = items.slice(0, max).join(', ');
  return items.length > max ? `${shown}, …` : shown;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function unknownVerdict(reason: string, provenance = PROVENANCE_IMPORT_SCAN): DependencyReachabilityVerdict {
  return { state: 'unknown', reason, provenance };
}

function decide(
  finding: ReachabilityTarget,
  files: readonly string[],
  scan: ImportScan,
  predicate: (file: string) => DependencyFileReachability,
): DependencyReachabilityVerdict {
  const name = finding.package.name;
  if (files.length === 0) {
    if (scan.failure) {
      return unknownVerdict(
        `the import scan did not complete (${scan.failure}) and found no importing file for ${name}; an incomplete scan is not evidence of unreachability`,
      );
    }
    if (!scan.complete) {
      return unknownVerdict(
        `the import scan stopped early and found no importing file for ${name}; an incomplete scan is not evidence of unreachability`,
      );
    }
    return unknownVerdict(
      `no source file in the project imports ${name}; an absent importer is not evidence of unreachability`,
    );
  }

  const reachableFiles: string[] = [];
  const unknownFiles: string[] = [];
  let thrown: { file: string; message: string } | null = null;

  for (const file of files) {
    let answer: unknown;
    try {
      answer = predicate(file);
    } catch (error) {
      if (!thrown) thrown = { file, message: errorMessage(error) };
      continue;
    }
    if (answer === 'reachable') reachableFiles.push(file);
    else if (answer === 'unreachable') continue;
    else if (answer === 'unknown') unknownFiles.push(file);
    else unknownFiles.push(`${file} (invalid answer ${JSON.stringify(answer)})`);
  }

  // Any throwing or unknown importer makes the whole verdict unknown: a partial
  // analysis must never read as a completed unreachability proof.
  if (thrown) {
    return unknownVerdict(
      `the reachability predicate threw for ${thrown.file}: ${thrown.message}; a failed check is not evidence of unreachability`,
    );
  }
  if (unknownFiles.length > 0) {
    return unknownVerdict(
      `reachability is unknown for ${unknownFiles.length} of ${files.length} importing file(s): ${sample(unknownFiles)}`,
    );
  }
  if (reachableFiles.length > 0) {
    return {
      state: 'reachable',
      reason: `reachable through importing file(s): ${sample(reachableFiles)}`,
      provenance: PROVENANCE_IMPORT_SCAN,
    };
  }
  if (!scan.complete) {
    return unknownVerdict(
      `every importing file found is unreachable, but the import scan did not complete (${scan.failure ?? 'unknown cause'}); an incomplete scan is not evidence of unreachability`,
    );
  }
  return {
    state: 'unreachable',
    reason: `all ${files.length} importing file(s) are unreachable in a completed analysis: ${sample(files)}`,
    provenance: PROVENANCE_IMPORT_SCAN,
  };
}

/**
 * Annotate dependency findings with a reachability state. Never mutates the
 * input findings and never changes a finding's own `state`.
 */
export function annotateDependencyReachability<T extends ReachabilityTarget>(
  findings: readonly T[],
  input: DependencyReachabilityInput = {},
): AnnotatedDependencyFinding<T>[] {
  const predicate = input.isFileReachable;
  if (!predicate) {
    return findings.map(
      (finding) =>
        ({
          ...finding,
          reachability: unknownVerdict(
            'no reachability predicate was supplied; importing files were not checked',
            PROVENANCE_UNANALYSED,
          ),
        }) as AnnotatedDependencyFinding<T>,
    );
  }
  if (!input.projectPath) {
    return findings.map(
      (finding) =>
        ({
          ...finding,
          reachability: unknownVerdict(
            'no project path was supplied, so importing source files could not be located',
            PROVENANCE_UNANALYSED,
          ),
        }) as AnnotatedDependencyFinding<T>,
    );
  }

  const scan = scanImports(input.projectPath);
  return findings.map(
    (finding) =>
      ({
        ...finding,
        reachability: decide(finding, importingFiles(scan.index, finding.package), scan, predicate),
      }) as AnnotatedDependencyFinding<T>,
  );
}

/** A finding carrying the annotation shape; useful to callers that only need that. */
export type ReachableDependencyFinding = AnnotatedDependencyFinding<DependencyFinding>;
