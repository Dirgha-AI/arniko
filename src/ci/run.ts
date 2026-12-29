/**
 * The pull-request check, end to end: two trees opened and scanned, the findings
 * compared, the gate evaluated, and what the comparison could not cover stated.
 *
 * A side is a commit or a directory, so the same pipeline compares a branch
 * against its base and a release tarball against the source it was built from.
 * Both sides are always read in full: the diff decides what the report shows, and
 * never what is scanned. That is the difference between this and a diff-aware scan
 * that reads only the changed files — a scan that did not read a file cannot say
 * the file is fine, and this command's output has to be able to say it.
 *
 * The scan is a seam so the pipeline can be exercised without scanner binaries:
 * `tests/ci/run.test.ts` drives it against real repositories and real directories,
 * which is what proves the deletion, introduction and coverage rules against
 * actual git and filesystem output rather than against a mock of them.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { GraphMode } from '../graph/scan.js';
import type { PolicyRule } from '../detectors/ruleEngine.js';
import type { ResolvedCiBaseline } from './baseline.js';
import type { ContractDocument } from '../contract/types.js';
import { censusFiles, familiesOf, isExcludedPath } from './census.js';
import { diffDocuments } from './diff.js';
import { evaluateGate } from './gate.js';
import type { CiExecutionOutcome } from './execution.js';
import { changedPaths, openTree, resolveTreeSource, type TreeIndex } from './tree.js';
import type { RuleApplication } from './rules.js';
import type {
  CiResult,
  CiSide,
  DiffEnvironment,
  FailOnRule,
  GateScope,
  NotCompared,
  ReportMode,
  ScannerDelta,
} from './types.js';

export interface CiScanRequest {
  side: 'base' | 'head';
  /** The ref as it was given, or the directory path. */
  ref: string;
  /** The commit sha, or `tree:<digest>` for a directory. */
  id: string;
  /** The tree to scan. */
  target: string;
  /** The policy rules in force for this side. */
  rules: PolicyRule[];
}

export interface CiScanOutput {
  document: ContractDocument;
  applied?: RuleApplication[];
  /** Exact native per-source errors; file coverage is derived separately. */
  execution?: CiExecutionOutcome;
}

export type CiScan = (request: CiScanRequest) => Promise<CiScanOutput>;

export interface CiRequest {
  /** Absolute path to the repository that refs resolve in. */
  repo: string;
  /** A commit, tag or branch, or a directory to compare as a tree. */
  base: string;
  head: string;
  failOn: FailOnRule[];
  scope: GateScope;
  /**
   * The rules in force for one side, resolved against that side's tree. A rules
   * file that lives in the repository is read from each side, so a change that
   * adds an exclusion shows up as a change in policy rather than hiding the
   * findings it excludes.
   */
  rulesFor: (side: 'base' | 'head', target: string) => PolicyRule[];
  rulesSource: string | null;
  tools: string[];
  graph: GraphMode;
  /** What the comment shows. Defaults to every change. */
  report?: ReportMode;
  /** Never relabel head-only discovery as new-code coverage. */
  discovery?: boolean;
  /** Row 045/046/047 source metadata for W4's report connection. */
  baseline?: ResolvedCiBaseline | null;
  /** Distinguishes the automatic default from an explicit scope selection. */
  automatic?: boolean;
}

/** The path a finding names, in the form git lists it. */
function normalisePath(path: string): string {
  return path.replace(/^\.\//, '');
}

function completedScanners(document: ContractDocument): Set<string> {
  return new Set(
    document.scanners.filter((scanner) => scanner.status === 'completed').map((scanner) => scanner.id),
  );
}

function scannerStatus(
  document: ContractDocument,
): (id: string) => { status: 'completed' | 'skipped' | 'failed' | 'absent'; reason: string | null } {
  const scanners = new Map(document.scanners.map((scanner) => [scanner.id, scanner]));
  return (id) => {
    const scanner = scanners.get(id);
    if (!scanner) return { status: 'absent', reason: null };
    return { status: scanner.status, reason: scanner.reason };
  };
}

/** How one side describes a scanner's absence, for the other side's report. */
function why(scanner: ContractDocument['scanners'][number] | undefined): string {
  if (!scanner) return 'not requested';
  const cause =
    scanner.status === 'skipped'
      ? `skipped, ${(scanner.skipReason ?? 'unsupported_target').replace(/_/g, ' ')}`
      : `failed, ${(scanner.failureKind ?? 'internal').replace(/_/g, ' ')}`;
  return scanner.reason ? `${cause}: "${scanner.reason}"` : cause;
}

/**
 * Scanners that completed on one side only.
 *
 * A scanner that ran on one side and not the other makes the two scans unequal, so
 * a finding's absence or presence across them is a fact about the run rather than
 * about the tree. The report says so; the gate refuses to answer when the loss is
 * on the head side.
 */
export function scannerDeltas(base: ContractDocument, head: ContractDocument): {
  onlyAtBase: ScannerDelta[];
  onlyAtHead: ScannerDelta[];
} {
  const atBase = new Map(base.scanners.map((scanner) => [scanner.id, scanner]));
  const atHead = new Map(head.scanners.map((scanner) => [scanner.id, scanner]));

  const onlyAtBase = base.scanners
    .filter((scanner) => scanner.status === 'completed' && atHead.get(scanner.id)?.status !== 'completed')
    .map((scanner) => ({ id: scanner.id, reason: why(atHead.get(scanner.id)) }));

  const onlyAtHead = head.scanners
    .filter((scanner) => scanner.status === 'completed' && atBase.get(scanner.id)?.status !== 'completed')
    .map((scanner) => ({ id: scanner.id, reason: why(atBase.get(scanner.id)) }));

  return { onlyAtBase, onlyAtHead };
}

/** A path a scanner could be wired to read at all, whatever this run said. */
function isScannablePath(path: string): boolean {
  return !isExcludedPath(path) && familiesOf(path).length > 0;
}

/** Paths a tree records as a submodule, which no scanner can read. */
function submodulesOf(tree: TreeIndex): Set<string> {
  return new Set(
    [...tree.entries].filter(([, object]) => object.startsWith('gitlink:')).map(([path]) => path),
  );
}

export async function runCi(request: CiRequest, scan: CiScan): Promise<CiResult> {
  const workRoot = mkdtempSync(join(tmpdir(), 'arniko-ci-'));
  try {
    const baseTree = openTree(resolveTreeSource(request.repo, request.base), workRoot, 'base');
    const headTree = openTree(resolveTreeSource(request.repo, request.head), workRoot, 'head');

    const baseScan = await scan({
      side: 'base',
      ref: baseTree.label,
      id: baseTree.id,
      target: baseTree.root,
      rules: request.rulesFor('base', baseTree.root),
    });
    const headScan = await scan({
      side: 'head',
      ref: headTree.label,
      id: headTree.id,
      target: headTree.root,
      rules: request.rulesFor('head', headTree.root),
    });

    const base: CiSide = {
      kind: baseTree.kind,
      label: baseTree.label,
      id: baseTree.id,
      document: baseScan.document,
    };
    const head: CiSide = {
      kind: headTree.kind,
      label: headTree.label,
      id: headTree.id,
      document: headScan.document,
    };

    const baseUnpacked = new Set(baseTree.unpacked);
    const headUnpacked = new Set(headTree.unpacked);

    // Both trees are counted, because an empty result only means something
    // against the denominator of what each run could read. The base census is not
    // decoration: a finding in a file the base run never read has no counterpart
    // to be compared with, and that is the whole reason it cannot be called new.
    const baseCensus = censusFiles({
      paths: [...baseTree.entries.keys()],
      unpacked: baseUnpacked,
      completed: completedScanners(base.document),
      submodules: submodulesOf(baseTree),
    });
    const census = censusFiles({
      paths: [...headTree.entries.keys()],
      unpacked: headUnpacked,
      completed: completedScanners(head.document),
      submodules: submodulesOf(headTree),
    });

    /**
     * Files this comparison could be read for: a scanner completed against the
     * head and was wired for the path, and either the change added the path or
     * the base run was wired for it too. This is the denominator an empty result
     * has to carry.
     */
    const comparable = [...headTree.entries.keys()].filter((path) => {
      // The same rule the census counts `analysed` by: a path Arniko skips as
      // vendored, or one whose kind no scanner reads, is not a file this
      // comparison looked at, whatever a reader table would say about the kind.
      if (!isScannablePath(path)) return false;
      if (census.readers(path).size === 0) return false;
      if (!baseTree.entries.has(path)) return true;
      return baseCensus.readers(path).size > 0;
    }).length;

    const environment: DiffEnvironment = {
      // What the tree holds decides whether a file was deleted. What the unpacked
      // tree produced decides whether anything could have read it, and those are
      // different questions: a `.gitattributes` edit that `export-ignore`s a
      // directory must not turn its findings into resolutions.
      fileExists: (path) => headTree.entries.has(normalisePath(path)),
      fileUnpacked: (path) => headUnpacked.has(normalisePath(path)),
      fileAnalysed: (path, scanner) => census.readers(normalisePath(path)).has(scanner),
      scannerAtHead: scannerStatus(head.document),
      fileExistsAtBase: (path) => baseTree.entries.has(normalisePath(path)),
      fileUnpackedAtBase: (path) => baseUnpacked.has(normalisePath(path)),
      fileAnalysedAtBase: (path, scanner) => baseCensus.readers(normalisePath(path)).has(scanner),
      scannerAtBase: scannerStatus(base.document),
    };

    const delta = changedPaths(baseTree, headTree);

    // Files the change touched that the head tree still holds and that some
    // registered scanner is wired for. A deleted file is not read by anything and
    // its findings are judged by the scanner instead; an image is read by nothing
    // and could not have been, so its absence from the census says nothing about
    // the run. A file the tree declares but `export-ignore` keeps out of the
    // archive is not filtered here on purpose: nothing read it, and that is what
    // the gate is told.
    const touched = [...delta.added, ...delta.modified].filter(isScannablePath).sort();
    const headUnread = touched.filter((path) => census.readers(path).size === 0);
    const baseUnreadExisted = delta.modified
      .filter(isScannablePath)
      .filter((path) => baseCensus.readers(path).size === 0)
      .sort();
    const addedPaths = new Set(delta.added);
    const unreadEverywhere = headUnread.filter(
      (path) => addedPaths.has(path) || baseCensus.readers(path).size === 0,
    );

    // Changed paths of a kind nothing here reads, or inside a skipped directory.
    // They are in no other list, and a report that dropped them would be silent
    // about part of the change.
    const notScannable = [...delta.added, ...delta.modified].filter((path) => !isScannablePath(path)).sort();

    const treesDiffer = baseTree.digest !== headTree.digest;
    const deltas = scannerDeltas(base.document, head.document);
    const notCompared: NotCompared = {
      // Read at head and not at base: the paths where an appearance can be real
      // and still unproven.
      baseUnread: baseUnreadExisted.filter((path) => census.readers(path).size > 0),
      headUnread,
      unreadBoth: unreadEverywhere,
      notScannable,
      removed: delta.removed.length,
      added: delta.added.length,
      scannersOnlyAtBase: deltas.onlyAtBase,
      scannersOnlyAtHead: deltas.onlyAtHead,
    };

    const diff = diffDocuments(base.document, head.document, environment);
    const execution: CiExecutionOutcome | undefined = baseScan.execution === undefined && headScan.execution === undefined
      ? undefined
      : { errors: [...(baseScan.execution?.errors ?? []), ...(headScan.execution?.errors ?? [])] };
    const gate = evaluateGate({
      base: base.document,
      head: head.document,
      diff,
      failOn: request.failOn,
      scope: request.scope,
      changed: { total: touched.length, unread: headUnread },
      // Two trees that differ, with nothing readable on either side, is a
      // comparison that read nothing. The headline says so, and the exit code has
      // to agree with it or a pipeline reads a pass.
      coverage: { comparable, treesDiffer },
      ...(execution ? { execution } : {}),
    });

    return {
      base,
      head,
      diff,
      census,
      baseCensus,
      comparable,
      changed: {
        total: touched.length,
        unread: headUnread,
        unreadAtBase: baseUnreadExisted,
        unreadEverywhere,
      },
      notCompared,
      ...(execution ? { execution } : {}),
      gate,
      rules: headScan.applied ?? baseScan.applied ?? [],
      rulesSource: request.rulesSource,
      scope: request.scope,
      report: request.report ?? 'full',
      failOn: request.failOn,
      ciInvocation: request.baseline ?? (request.discovery
        ? { kind: 'head-only', head: request.head, reason: 'no-baseline' }
        : null),
    };
  } finally {
    rmSync(workRoot, { recursive: true, force: true });
  }
}
