/**
 * Running one tree through the pipeline the CLI runs.
 *
 * The benchmark does not call the scanners directly: it starts the orchestrator
 * and normalises the result through the same contract `arniko scan` writes, so a
 * number here is a number about the product rather than about an adapter on its
 * own. Two consequences are deliberate:
 *
 * - **A copy, not the corpus.** The trees are copied out of the checkout before
 *   scanning. Opengrep skips paths called `tests/` by default, and a benchmark
 *   that silently scanned nothing would report a clean run.
 * - **No database.** A benchmark of a hundred trees must not write a hundred
 *   scans into whatever database the environment points at, so the connection
 *   string is cleared for the duration and restored afterwards.
 */

import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normaliseScan } from '../contract/normalise.js';
import type { ContractDocument } from '../contract/types.js';
import { openScanGraph } from '../graph/scan.js';
import { JudgementProtocol } from '../judge/protocol.js';
import { ScanOrchestrator } from '../orchestrator.js';
import type { ScoredFinding, TargetKind, TargetScanner } from './types.js';

/** The benchmark is not the installed package, so it reads the version the same way the CLI does. */
export function engineVersion(): string {
  try {
    const packagePath = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'package.json');
    return (JSON.parse(readFileSync(packagePath, 'utf8')) as { version?: string }).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

export interface ScanEnvironment {
  /** Rules opengrep applies; the corpus ships its own pack. */
  rules: string | null;
  graph: 'on' | 'off';
}

export interface TargetScan {
  kind: TargetKind;
  case: string;
  scanners: TargetScanner[];
  findings: ScoredFinding[];
  /** How the code graph went, so a run of `present` states can be explained. */
  graph: { status: string; detail?: string };
  durationMs: number;
}

/** Where a case's tree is copied for the scan, and where its graph index lives. */
export interface TargetWorkspace {
  root: string;
  path: string;
  indexRoot: string;
}

/**
 * A scratch root for the whole run. Every tree is copied under it and indexed
 * under `index/`, which keeps the graph out of the scanned tree.
 */
export function createWorkspace(): { root: string; target(caseId: string, kind: TargetKind, source: string): TargetWorkspace } {
  const root = mkdtempSync(join(tmpdir(), 'arniko-benchmark-'));
  mkdirSync(join(root, 'index'), { recursive: true });
  return {
    root,
    target(caseId, kind, source) {
      const path = join(root, 'cases', caseId, kind);
      mkdirSync(dirname(path), { recursive: true });
      cpSync(source, path, { recursive: true });
      return { root, path, indexRoot: join(root, 'index', caseId, kind) };
    },
  };
}

/**
 * Runs every scanner a case names against one of its trees.
 *
 * `graph` is off for `iac` and `dependency` trees: no call graph exists over a
 * Terraform file or a lockfile, so the index would only add a state to a finding
 * it cannot reason about.
 */
export async function scanTarget(
  workspace: TargetWorkspace,
  caseId: string,
  kind: TargetKind,
  scanners: string[],
  environment: ScanEnvironment,
  /**
   * Adapter options that change what a scanner finds without changing which
   * scanner runs: today only opengrep's taint depth. Passed as the CLI passes
   * its own flags, so a benchmark row can price a toggle by running it.
   */
  scannerOptions?: { interprocedural?: boolean },
): Promise<TargetScan> {
  const started = process.hrtime.bigint();
  const graph = openScanGraph({
    target: workspace.path,
    indexRoot: workspace.indexRoot,
    mode: environment.graph,
  });
  let document: ContractDocument;
  {
    const orchestrator = new ScanOrchestrator({
      tools: scanners,
      target: workspace.path,
      concurrency: 2,
      ...(graph ? { graph } : {}),
      ...(scannerOptions && scannerOptions.interprocedural !== undefined
        ? { scanners: { opengrep: { config: { interprocedural: scannerOptions.interprocedural } } } }
        : {}),
    });
    orchestrator.start();
    let state = orchestrator.getState();
    while (state.status === 'running') {
      await new Promise((resolve) => setTimeout(resolve, 100));
      state = orchestrator.getState();
    }
    document = await normaliseScan(
      {
        scanId: `benchmark-${caseId}-${kind}`,
        status: state.status === 'failed' ? 'failed' : 'completed',
        target: workspace.path,
        findings: state.findings ?? [],
        scanners: state.scanners ?? [],
        startedAt: state.startedAt ?? null,
        completedAt: state.completedAt ?? null,
        durationMs: state.durationMs ?? null,
        error: state.error ?? null,
        engineVersion: engineVersion(),
        risk: state.risk ?? null,
      },
      new JudgementProtocol(graph ? { reachability: graph } : {}),
    );
  }
  // Read after the scan: the provider loads its index lazily, on the first
  // question a finding asks, so a summary taken earlier always reads idle.
  const graphSummary: { status: string; detail?: string } = graph ? describeGraph(graph) : { status: 'off' };

  const findings: ScoredFinding[] = document.findings.map((finding) => ({
    case: caseId,
    target: kind,
    scanner: finding.scanner,
    rule: finding.rule ?? null,
    state: finding.state,
    cwe: finding.cwe,
    file: finding.location ? relative(workspace.path, finding.location.file) : null,
    line: finding.location?.line ?? null,
    matched: false,
  }));

  return {
    kind,
    case: caseId,
    scanners: document.scanners.map((entry) => ({
      id: entry.id,
      status: entry.status,
      reason: entry.reason,
    })),
    findings,
    graph: graphSummary,
    durationMs: Number((process.hrtime.bigint() - started) / 1_000_000n),
  };
}

function describeGraph(graph: ReturnType<typeof openScanGraph>): { status: string; detail?: string } {
  const description = graph?.describe();
  if (!description) return { status: 'off' };
  if (description.status === 'idle') {
    return {
      status: 'idle',
      detail: 'no finding carried a file and line, so nothing was indexed',
    };
  }
  if (description.status === 'unavailable') return { status: 'unavailable', detail: description.reason };
  return { status: 'analysed', detail: `${description.files} files, ${description.entries} entry points, ${description.sinks} sinks` };
}

/**
 * The rules opengrep reads and the connection string the orchestrator must not
 * see.
 *
 * Applied once around the whole run rather than per tree: targets are scanned
 * concurrently, and a per-tree save-and-restore would let one target put back
 * values another is still relying on.
 */
export function applyEnvironment(environment: ScanEnvironment): () => void {
  const saved = {
    database: process.env['ARNIKO_DATABASE_URL'],
    databaseUrl: process.env['DATABASE_URL'],
    rules: process.env['OPENGREP_RULES'],
  };
  delete process.env['ARNIKO_DATABASE_URL'];
  delete process.env['DATABASE_URL'];
  if (environment.rules) process.env['OPENGREP_RULES'] = environment.rules;
  return () => {
    for (const [key, value] of [
      ['ARNIKO_DATABASE_URL', saved.database],
      ['DATABASE_URL', saved.databaseUrl],
      ['OPENGREP_RULES', saved.rules],
    ] as const) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
}

export function removeWorkspace(root: string): void {
  rmSync(root, { recursive: true, force: true });
}
