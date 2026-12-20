/**
 * The review loop, end to end.
 *
 * Change -> snapshot -> scan -> units -> brief -> reviewer -> verifier ->
 * outcome -> receipt. Each arrow is a module this repository already had, or a
 * small one beside this file; nothing here re-derives the diff, the graph, the
 * contract or the exporters.
 *
 * Two seams keep the loop testable without a scanner binary or a network:
 * `scan` returns a contract document, and `graph` returns a reachability
 * provider. The real CLI wires `scanTree` and `openScanGraph`; a test wires a
 * document and a fake provider, which is what proves the state rules against
 * fixed evidence rather than against whatever is installed on the host.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest } from '../contract/canonical.js';
import { CONTRACT_VERSION, type ContractDocument, type ContractFinding, type Severity } from '../contract/types.js';
import { osvScanFailure, scanOsvDependencies, type OsvScanOptions, type OsvScanResult } from '../dependencies/osv/scan.js';
import type { ReachabilityProvider } from '../judge/types.js';
import { buildBrief, REVIEW_CONVENTIONS, type BriefCaps, type BriefCandidate, type ReviewBrief } from './brief.js';
import { changedFilePaths, diffSnapshots, lineDelta, type SnapshotDelta } from './change.js';
import { briefDependency, reviewDependencyRecord } from './dependencies.js';
import { openSnapshot, type Snapshot } from './snapshot.js';
import { askGraph, runVerifierSession } from './verify.js';
import { decideVerdict, exitCodeFor, sealReceipt, type UnsealedReceipt } from './receipt.js';
import { reviewedFinding } from './outcome.js';
import { buildUnits } from './units.js';
import type { Reviewer } from './reviewer.js';
import type {
  Candidate,
  GraphAnswer,
  Receipt,
  ReviewChange,
  ReviewGraphRecord,
  ReviewedFinding,
  ReviewScanRecord,
} from './types.js';

export interface ReviewScanInput {
  /** The immutable snapshot root the scanners read. */
  target: string;
  scanId: string;
}

export interface ReviewScanResult {
  document: ContractDocument;
}

export type ReviewScan = (input: ReviewScanInput) => Promise<ReviewScanResult>;

/** A provider plus what it did, when the provider can describe itself. */
export interface ReviewGraph extends ReachabilityProvider {
  describe?(): unknown;
}

export type ReviewGraphFactory = (target: string) => ReviewGraph | null;

/** The lockfile/OSV pass a review runs. A test supplies a fixed answer. */
export type ReviewDependencyScan = (target: string) => Promise<OsvScanResult>;

export interface RunReviewOptions {
  repo: string;
  /** Null with `all: true`. */
  base: string | null;
  head: string;
  all: boolean;
  reviewer: Reviewer;
  scan: ReviewScan;
  graph?: ReviewGraphFactory;
  /** Defaults to the real lockfile reader and OSV client. */
  dependencyScan?: ReviewDependencyScan;
  /** Cache and offline settings for the default dependency scan. */
  dependencyOptions?: Omit<OsvScanOptions, 'projectPath'>;
  /** How many units may be reviewed. The rest are named, not dropped. */
  maxUnits?: number;
  caps?: Partial<BriefCaps>;
  /** A receipt digest this one follows, for the chain. */
  previousReceipt?: string | null;
}

export interface ReviewRun {
  receipt: Receipt;
  document: ContractDocument | null;
  briefs: ReviewBrief[];
  /** The OSV pass, whether it completed, was skipped or failed. */
  dependencies: OsvScanResult;
  exitCode: number;
}

const DEFAULT_MAX_UNITS = 40;

function shortId(value: unknown): string {
  return digest(value).replace(/^sha256:/, '').slice(0, 16);
}

function lineAt(snapshot: Snapshot, file: string, line: number): string | null {
  const text = snapshot.read(file);
  if (text === null) return null;
  const value = text.split('\n')[line - 1];
  return value === undefined ? null : value.replace(/\r$/, '');
}

function findingToCandidate(snapshot: Snapshot, finding: ContractFinding): Candidate | null {
  const file = finding.location?.file;
  const line = finding.location?.line;
  if (!file || line === null || line === undefined) return null;
  const source = lineAt(snapshot, file, line);
  // The excerpt is redacted for a secret, so it is the fallback and never the
  // first choice: a verified quote has to be the text the snapshot holds. An
  // empty quote is kept rather than dropped: the verifier records it as unknown,
  // which is visible, instead of the finding disappearing from the receipt.
  const quote = source !== null && source.trim() !== '' ? source : (finding.excerpt ?? '');
  return {
    id: `cand_${shortId({ producer: 'scanner', scanner: finding.scanner, file, line, title: finding.title })}`,
    producer: 'scanner',
    origin: finding.scanner,
    title: finding.title,
    message: finding.message,
    severity: finding.severity,
    cwe: finding.cwe,
    file,
    line,
    quote,
  };
}

function modelToCandidate(reviewer: Reviewer, finding: {
  title: string;
  message?: string;
  severity: Severity;
  file: string;
  line: number;
  quote: string;
  cwe?: string;
}): Candidate {
  return {
    id: `cand_${shortId({ producer: 'model', origin: reviewer.id, file: finding.file, line: finding.line, title: finding.title })}`,
    producer: 'model',
    origin: reviewer.id,
    title: finding.title,
    message: finding.message ?? finding.title,
    severity: finding.severity,
    cwe: finding.cwe ?? null,
    file: finding.file,
    line: finding.line,
    quote: finding.quote,
  };
}

function scanRecord(document: ContractDocument): ReviewScanRecord {
  const coverage = document.coverage;
  return {
    document: CONTRACT_VERSION,
    sha256: digest(document),
    coverageComplete:
      coverage.requested > 0 && coverage.completed === coverage.requested && coverage.failed === 0,
  };
}

function graphRecord(graph: ReviewGraph, described: unknown): ReviewGraphRecord | null {
  if (described === null || described === undefined) return null;
  const value = described as {
    status?: unknown;
    analysisId?: unknown;
    files?: unknown;
    entries?: unknown;
  };
  if (typeof value.status !== 'string') return null;
  return {
    provider: graph.id,
    version: graph.version,
    status: value.status,
    analysisId: typeof value.analysisId === 'string' ? value.analysisId : null,
    files: typeof value.files === 'number' ? value.files : 0,
    entries: typeof value.entries === 'number' ? value.entries : 0,
  };
}

function scanGaps(document: ContractDocument): string[] {
  const gaps: string[] = [];
  for (const scanner of document.scanners) {
    if (scanner.status === 'failed') gaps.push(`scanner:${scanner.id}:failed:${scanner.reason ?? scanner.failureKind ?? 'no reason'}`);
    else if (scanner.status === 'skipped') gaps.push(`scanner:${scanner.id}:skipped:${scanner.reason ?? scanner.skipReason ?? 'no reason'}`);
  }
  return gaps;
}

/**
 * Run one review. The caller supplies the reviewer, which is why a run with
 * `--reviewer none` never reaches a model and why a test can supply one whose
 * answer is a fixed string.
 */
export async function runReview(options: RunReviewOptions): Promise<ReviewRun> {
  const workRoot = mkdtempSync(join(tmpdir(), 'arniko-review-'));
  try {
    const head = openSnapshot(options.repo, options.head, workRoot, 'head');
    const base = options.all || options.base === null ? null : openSnapshot(options.repo, options.base, workRoot, 'base');
    const delta: SnapshotDelta | null = base ? diffSnapshots(base, head) : null;

    const changed = delta ? changedFilePaths(delta) : [...head.paths].sort();
    // A removed file has no text to review at head. Its findings belong to the
    // comparison, not to a brief about a file that is gone.
    const paths = changed.filter((path) => head.paths.has(path));

    const scanId = `review_${head.id.replace(/^tree:/, '').slice(0, 12)}`;
    const scanned = await options.scan({ target: head.root, scanId });
    const document = scanned.document;

    // The dependency pass is not a scanner in the scan document: it asks a
    // remote database about lockfile pins, and a review has to be able to say it
    // did not run. The result travels beside the scan and is named in the brief
    // and the receipt.
    const dependencyScan: ReviewDependencyScan =
      options.dependencyScan ??
      ((target) =>
        scanOsvDependencies({
          projectPath: target,
          ...(options.dependencyOptions ?? {}),
        }));
    let dependencies: OsvScanResult;
    try {
      dependencies = await dependencyScan(head.root);
    } catch (error) {
      dependencies = osvScanFailure(
        head.root,
        `the OSV dependency pass threw: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    const dependencyBrief = briefDependency(dependencies);

    const incomplete: string[] = [];
    incomplete.push(...scanGaps(document));
    if (dependencies.status === 'failed' || dependencies.status === 'incomplete') {
      incomplete.push(`dependencies:osv:${dependencies.status}:${dependencies.reason ?? 'no reason'}`);
    }
    if (dependencies.unknown.length > 0) {
      incomplete.push(
        `dependencies:osv:${dependencies.unknown.length} package or advisory question(s) could not be answered`,
      );
    }

    const deltaFor = (path: string) => {
      if (!base || base.kind !== 'commit' || head.kind !== 'commit') return null;
      return lineDelta(options.repo, base.id, head.id, path);
    };

    const units = await buildUnits(head, { paths, deltaFor });

    const scannerCandidates: Candidate[] = [];
    for (const finding of document.findings) {
      const candidate = findingToCandidate(head, finding);
      if (!candidate) continue;
      if (!paths.includes(candidate.file)) continue;
      scannerCandidates.push(candidate);
    }
    for (const unit of units) {
      unit.candidates = scannerCandidates.filter((candidate) => candidate.file === unit.path).length;
    }

    const maxUnits = options.maxUnits ?? DEFAULT_MAX_UNITS;
    // Units with candidates first: they are the ones most likely to answer the
    // question the scan already asked. Ties fall back to path order, so two runs
    // over the same tree review the same units.
    const ordered = [...units].sort((a, b) => {
      if (a.candidates !== b.candidates) return b.candidates - a.candidates;
      return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
    });
    const reviewedUnits = ordered.slice(0, maxUnits);
    const unitsUnreviewed = Math.max(0, units.length - reviewedUnits.length);
    if (unitsUnreviewed > 0) {
      incomplete.push(`review:units:${unitsUnreviewed} over the cap of ${maxUnits} were not opened`);
    }

    const graph = options.graph?.(head.root) ?? null;
    const graphByCandidate = new Map<string, GraphAnswer | null>();
    for (const candidate of scannerCandidates) {
      if (!reviewedUnits.some((unit) => unit.path === candidate.file)) continue;
      graphByCandidate.set(candidate.id, await askGraph(graph, candidate));
    }

    const briefs: ReviewBrief[] = [];
    const modelCandidates: Candidate[] = [];
    for (const unit of reviewedUnits) {
      const candidates: BriefCandidate[] = scannerCandidates
        .filter((candidate) => candidate.file === unit.path)
        .map((candidate) => ({ candidate, graph: graphByCandidate.get(candidate.id) ?? null }));
      const brief = buildBrief({
        change: changeRecord(base, head, delta, paths.length),
        unit,
        candidates,
        conventions: REVIEW_CONVENTIONS,
        dependencies: dependencyBrief,
        ...(options.caps ? { caps: options.caps } : {}),
      });
      briefs.push(brief);
      if (brief.truncated) incomplete.push(`brief:${unit.path}:truncated`);

      if (!options.reviewer.available) continue;
      const session = await options.reviewer.start(brief);
      try {
        const answer = await session.ask(
          `Review ${unit.path}. Return only the JSON document described in the system prompt.`,
        );
        if (!answer.accepted) {
          incomplete.push(`review:${unit.path}:rejected:${answer.reason ?? 'no reason'}`);
          continue;
        }
        for (const finding of answer.findings) {
          modelCandidates.push(modelToCandidate(options.reviewer, finding));
        }
      } finally {
        await session.close();
      }
    }

    if (!options.reviewer.available) {
      incomplete.push('reviewer:none: no advisory reviewer ran, so this receipt carries no verdict on the change');
    }

    // The graph is asked for a model candidate too: the model may name a sink
    // the scan did not, and the same path rule applies to it.
    for (const candidate of modelCandidates) {
      graphByCandidate.set(candidate.id, await askGraph(graph, candidate));
    }

    const allCandidates = [...scannerCandidates.filter((candidate) =>
      reviewedUnits.some((unit) => unit.path === candidate.file),
    ), ...modelCandidates];
    const records = await runVerifierSession({
      snapshot: head,
      candidates: allCandidates,
      graphFor: (candidate) => graphByCandidate.get(candidate.id) ?? null,
    });

    const findings: ReviewedFinding[] = [];
    const refuted: Array<{ candidateId: string; reason: string }> = [];
    for (const record of records) {
      const candidate = allCandidates.find((entry) => entry.id === record.candidateId);
      if (!candidate) continue;
      if (record.decision === 'refute') {
        refuted.push({ candidateId: candidate.id, reason: record.reason });
        continue;
      }
      const finding = reviewedFinding(candidate, record, null);
      if (finding) findings.push(finding);
    }

    const verdict = decideVerdict({
      available: options.reviewer.available,
      units: units.length,
      unitsUnreviewed,
      dependenciesIncomplete: dependencies.status === 'failed' || dependencies.status === 'incomplete',
      findings,
    });

    const unsettled = findings.filter((finding) => finding.state === 'unknown').length;
    if (unsettled > 0) {
      incomplete.push(`review:unknown:${unsettled} candidate(s) were proposed and could not be settled`);
    }
    const briefDigest = digest(briefs.map((brief) => ({ path: brief.unit.path, digest: brief.digest })));
    const described = graph && typeof graph.describe === 'function' ? graph.describe() : null;
    const unsealed: UnsealedReceipt = {
      version: 'arniko.receipt/1',
      change: changeRecord(base, head, delta, paths.length),
      scan: scanRecord(document),
      graph: graph && described !== null ? graphRecord(graph, described) : null,
      dependencies: reviewDependencyRecord(dependencies),
      review: {
        engine: options.reviewer.id,
        available: options.reviewer.available,
        brief: briefDigest,
        units: units.length,
        unitsUnreviewed,
      },
      findings,
      refuted,
      verdict,
      incomplete,
    };

    const receipt = sealReceipt(unsealed, options.previousReceipt ?? null);
    return { receipt, document, briefs, dependencies, exitCode: exitCodeFor(verdict) };
  } finally {
    rmSync(workRoot, { recursive: true, force: true });
  }
}

function changeRecord(
  base: Snapshot | null,
  head: Snapshot,
  delta: SnapshotDelta | null,
  files: number,
): ReviewChange {
  return {
    base: base ? base.id : null,
    head: head.id,
    dirty: head.kind === 'directory',
    files,
    added: delta?.added.length ?? 0,
    removed: delta?.removed.length ?? 0,
    modified: delta?.modified.length ?? 0,
  };
}
