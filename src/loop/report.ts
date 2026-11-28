/**
 * Assembling and rendering one loop report.
 *
 * The report is the artefact: two documents, the movement between them, the KPI
 * arithmetic over that movement, and the work the movement implies. It reads
 * through the same presentation contract every other surface uses — verdict
 * first, denominators never absolutes, no alarm wording — and its rendered text
 * is checked by `assertPresentable` before anyone sees it.
 *
 * The boundary block is not decoration. A loop proposes and never applies, so the
 * report says in its own words what it did, what it did not do, and what it could
 * not analyse. A reader who stops after that block still knows whether this is a
 * complete answer or a partial one, and why.
 */

import path from 'node:path';
import type { ContractDocument, ContractFinding } from '../contract/types.js';
import { assertPresentable } from '../contract/present.js';
import { censusOf, judgesLost, type DocumentCensus } from './census.js';
import { pairFindings } from './identity.js';
import { classCensus, loopKpis, type ClassRow, type Kpi } from './kpi.js';
import { deriveTasks, type LoopTask } from './tasks.js';
import { KIND_ORDER, transitionsOf, type LoopTransition, type TransitionKind } from './transitions.js';


export const LOOP_SCHEMA = 'arniko.loop/1';

export interface LoopSide {
  /** `sha256:` over the canonical document. */
  digest: string;
  /** Where the document was read from, as the caller named it. */
  path: string | null;
  scanId: string;
  completedAt: string | null;
  engine: string;
  /** The commit the scan is claimed to describe, and whether the repository was asked. */
  commit: { id: string | null; verified: boolean };
}

export interface LoopBoundary {
  did: string[];
  didNotDo: string[];
  couldNotAnalyse: string[];
}

export interface LoopReport {
  schema: typeof LOOP_SCHEMA;
  base: LoopSide;
  head: LoopSide;
  census: { base: DocumentCensus; head: DocumentCensus };
  transitions: LoopTransition[];
  /** Counts per kind, every kind present, so a reader sees the zeros too. */
  movement: Record<TransitionKind, number>;
  kpis: Kpi[];
  classes: ClassRow[];
  tasks: LoopTask[];
  boundary: LoopBoundary;
}

export interface LoopReportInput {
  base: ContractDocument;
  head: ContractDocument;
  basePath?: string | null;
  headPath?: string | null;
  repository?: string | null;
  baseCommit?: string | null;
  headCommit?: string | null;
  /** Whether each commit was resolved in the repository, when one was named. */
  commitsVerified?: { base: boolean; head: boolean };
  /** Answers whether a path exists at the head commit. Absent when no repository was named. */
  fileAtHead?: (path: string) => boolean;
}

function sideOf(
  document: ContractDocument,
  census: DocumentCensus,
  path: string | null,
  commit: string | null,
  verified: boolean,
): LoopSide {
  return {
    digest: census.digest,
    path,
    scanId: census.scanId,
    completedAt: census.completedAt,
    engine: document.engine.version,
    commit: { id: commit, verified },
  };
}

/**
 * Finding locations as the scan target saw them, relative to it.
 *
 * A scanner given an absolute root reports absolute paths, and a path is only
 * comparable with a commit when it is relative to the repository the commit is
 * in. Rewriting here rather than in the transition code keeps the one place that
 * decides what a location means, and leaves the document's own digest over the
 * bytes as they arrived.
 */
function relativeLocations(document: ContractDocument): ContractDocument {
  const root = document.scan.target.value;
  if (!root) return document;
  const relative = (file: string): string => {
    if (!path.isAbsolute(file)) return file;
    const fromRoot = path.relative(path.resolve(root), file);
    return fromRoot.startsWith('..') ? file : fromRoot.split(path.sep).join('/');
  };
  const findings = document.findings.map((finding) => {
    if (!finding.location) return finding;
    return { ...finding, location: { ...finding.location, file: relative(finding.location.file) } } as ContractFinding;
  });
  return { ...document, findings };
}

function movementOf(transitions: LoopTransition[]): Record<TransitionKind, number> {
  const counts = Object.fromEntries(KIND_ORDER.map((kind) => [kind, 0])) as Record<TransitionKind, number>;
  for (const transition of transitions) counts[transition.kind] += 1;
  return counts;
}

/**
 * What the report could not analyse, from the documents themselves.
 *
 * Every entry cites the field it came from: a scanner that did not complete, an
 * analysis that was not registered, a state whose support is a refusal, and a
 * retirement the pair cannot settle. Nothing here is a guess about why.
 */
function couldNotAnalyse(
  transitions: LoopTransition[],
  base: DocumentCensus,
  head: DocumentCensus,
  namedRepository: boolean,
  namedHeadCommit: boolean,
): string[] {
  const lines: string[] = [];
  for (const scanner of head.scanners.notCompleted) {
    lines.push(`${scanner.id} did not complete on the head document (${scanner.status}${scanner.reason ? `: ${scanner.reason}` : ''})`);
  }
  for (const judge of judgesLost(base, head)) {
    lines.push(`the analysis ${judge} ran on the base document and not on the head one, so the head document settles less`);
  }
  if (head.judges.length === 0) {
    lines.push('no analysis was registered on the head document, so no state there came from the code graph');
  }
  const unverifiable = transitions.filter(
    (transition) => transition.kind === 'retired_unverified' || transition.kind === 'retired_unobserved',
  );
  if (unverifiable.length > 0) {
    lines.push(
      `${unverifiable.length} retirement(s) cannot be told from a blind spot: ${unverifiable
        .slice(0, 5)
        .map((transition) => transition.location.base ?? transition.finding.title)
        .join(', ')}${unverifiable.length > 5 ? ' and others' : ''}`,
    );
  }
  if (!namedRepository) {
    lines.push('no repository was named, so no retirement was checked against a commit');
  } else if (!namedHeadCommit) {
    lines.push('no head commit was named, so no retirement was checked against a commit');
  }
  const unknownHead = transitions.filter((transition) => transition.state.head === 'unknown');
  if (unknownHead.length > 0) {
    lines.push(
      `${unknownHead.length} finding(s) are unknown on the head document, with the refusal recorded as their support: ${unknownHead[0]?.evidence.head ?? 'no reason'}`,
    );
  }
  const presentOnly = head.states.present;
  if (presentOnly > 0) {
    lines.push(`${presentOnly} finding(s) are present with no route analysis, so their reach is unmeasured`);
  }
  if (base.findings > 0 && head.findings === 0) {
    lines.push('the head document holds no findings; the report cannot tell a target with nothing in it from a scan that looked at nothing');
  }
  return lines;
}

export function buildLoopReport(input: LoopReportInput): LoopReport {
  const baseCensus = censusOf(input.base);
  const headCensus = censusOf(input.head);
  const headScanners = new Map(input.head.scanners.map((scanner) => [scanner.id, scanner]));

  const baseView = relativeLocations(input.base);
  const headView = relativeLocations(input.head);
  const pairs = pairFindings(baseView.findings, headView.findings);
  const transitions = transitionsOf(
    pairs,
    input.fileAtHead ? { headScanners, fileAtHead: input.fileAtHead } : { headScanners },
  );

  const repository = input.repository ?? null;
  const baseVerified = input.commitsVerified?.base ?? false;
  const headVerified = input.commitsVerified?.head ?? false;
  const kpis = loopKpis(transitions, baseCensus, headCensus);
  const tasks = deriveTasks({ transitions, base: baseCensus, head: headCensus });

  const did = [
    `read two contract documents: ${input.base.findings.length} findings on the base document and ${input.head.findings.length} on the head one`,
    `paired ${pairs.filter((pair) => pair.identity !== null).length} findings by id or by content and classified ${transitions.length} transitions`,
    `computed ${kpis.length} KPIs from the documents and their census`,
    `derived ${tasks.length} tasks with a target state and the evidence it needs`,
  ];
  if (repository && headVerified) {
    did.push(`checked each retirement against ${input.headCommit} in ${repository}`);
  }

  const didNotDo = [
    'ran no scanner: every number here is arithmetic over the two documents it was given',
    'changed no file in the repository, and wrote no pull request, issue or message',
    'applied no task: the task list is a proposal for a person to merge',
    'scored nothing: the risk model is a triage aid and no KPI uses it',
  ];

  return {
    schema: LOOP_SCHEMA,
    base: sideOf(input.base, baseCensus, input.basePath ?? null, input.baseCommit ?? null, baseVerified),
    head: sideOf(input.head, headCensus, input.headPath ?? null, input.headCommit ?? null, headVerified),
    census: { base: baseCensus, head: headCensus },
    transitions,
    movement: movementOf(transitions),
    kpis,
    classes: classCensus(transitions),
    tasks,
    boundary: {
      did,
      didNotDo,
      couldNotAnalyse: couldNotAnalyse(transitions, baseCensus, headCensus, repository !== null, headVerified),
    },
  };
}

const KIND_LABELS: Record<TransitionKind, string> = {
  narrowed_proven: 'narrowed, proven',
  narrowed_excluded: 'narrowed, excluded',
  evidence_strengthened: 'evidence strengthened',
  evidence_regressed: 'evidence regressed',
  escalated: 'escalated',
  widened_new: 'appeared',
  retired_observed: 'retired, observed',
  retired_deleted_file: 'retired, file deleted',
  retired_unverified: 'retired, unverified',
  retired_unobserved: 'retired, unobserved',
  held: 'held',
};

const TASK_LABELS: Record<LoopTask['kind'], string> = {
  'restore-analysis': 'restore the analysis',
  'contain-escalation': 'contain the escalation',
  determine: 'settle the route',
  'make-analysable': 'make analysable',
  'restore-scanner': 'restore the scanner',
  'review-exclusion': 'review the exclusion',
  'settle-retirement': 'settle the retirement',
};

function short(digest: string, length = 12): string {
  return digest.replace(/^sha256:/, '').slice(0, length);
}

function pad(value: string, width: number): string {
  return value.length >= width ? value : value + ' '.repeat(width - value.length);
}

function formatKpiValue(kpi: Kpi): string {
  if (kpi.value === null) return 'no value';
  if (kpi.unit === 'ratio') return kpi.value.toFixed(2);
  if (kpi.unit === 'days') return `${kpi.value.toFixed(1)} days`;
  return String(kpi.value);
}

function formatFraction(kpi: Kpi): string {
  return `${kpi.numerator}/${kpi.denominator}`;
}

/** Rows padded to their column's width, joined with two spaces, header first. */
function columns(rows: string[][]): string[] {
  const widths: number[] = [];
  for (const row of rows) {
    for (const [index, cell] of row.entries()) widths[index] = Math.max(widths[index] ?? 0, cell.length);
  }
  return rows.map((row) =>
    row
      .map((cell, index) => (index === row.length - 1 ? cell : pad(cell, widths[index] ?? 0)))
      .join('  ')
      .replace(/\s+$/, ''),
  );
}

/** Renders the report as text a terminal reader can follow. Checked before it is returned. */
export function renderLoopReport(report: LoopReport): string {
  const lines: string[] = [];
  const side = (label: string, entry: LoopSide) => {
    const commit = entry.commit.id ?? 'none named';
    const verified = entry.commit.id === null ? '' : entry.commit.verified ? ' verified' : ' not verified';
    lines.push(`  ${pad(label, 5)}sha256:${short(entry.digest)}  scan ${short(entry.scanId)}  completed ${entry.completedAt ?? 'unrecorded'}  commit ${commit}${verified}`);
  };

  lines.push('arniko loop report');
  side('base', report.base);
  side('head', report.head);
  lines.push('');

  const { base, head } = report.census;
  lines.push(`MOVEMENT — ${head.findings} findings in the head document, ${base.findings} in the base one, ${report.transitions.length} transitions`);
  for (const kind of KIND_ORDER) {
    lines.push(`  ${pad(KIND_LABELS[kind], 22)}${report.movement[kind]}`);
  }
  lines.push('');

  lines.push('TRANSITIONS');
  const rows = report.transitions.slice(0, 40);
  const table = columns([
    ['KIND', 'IDENTITY', 'FROM', 'TO', 'LOCATION', 'WHY'],
    ...rows.map((transition) => [
      transition.kind,
      transition.identity ?? 'none',
      transition.state.base ?? 'absent',
      transition.state.head ?? 'absent',
      transition.location.head ?? transition.location.base ?? 'no location',
      transition.reason,
    ]),
  ]);
  if (table[0]) lines.push(`  ${table[0]}`);
  for (const row of table.slice(1)) lines.push(`  ${row}`);
  if (report.transitions.length > rows.length) lines.push(`  ${report.transitions.length - rows.length} more, in the JSON report`);
  lines.push('');

  lines.push('KPIs — head beside base; comparable means the census held');
  const kpiTable = columns([
    ['KPI', 'HEAD', 'BASE', 'CHANGE', 'FRACTION', 'COMPARABLE'],
    ...report.kpis.map((kpi) => {
      const previous = kpi.previous === null ? 'no value' : kpi.unit === 'days' ? `${kpi.previous.toFixed(1)} days` : kpi.previous.toFixed(2);
      const change = kpi.delta === null ? 'no value' : `${kpi.delta >= 0 ? '+' : ''}${kpi.delta.toFixed(2)}`;
      return [kpi.label, formatKpiValue(kpi), previous, change, formatFraction(kpi), kpi.comparable ? 'yes' : 'no'];
    }),
  ]);
  if (kpiTable[0]) lines.push(`  ${kpiTable[0]}`);
  for (const row of kpiTable.slice(1)) lines.push(`  ${row}`);
  const reasons = [...new Set(report.kpis.filter((kpi) => !kpi.comparable).map((kpi) => kpi.note))];
  for (const reason of reasons) lines.push(`  every value above: ${reason}`);
  lines.push('');

  lines.push('BY CLASS');
  const classTable = columns([
    ['CLASS', 'FINDINGS', 'ANALYSED', 'CLAIMED', 'NARROWED', 'APPEARED', 'RETIRED'],
    ...report.classes.map((row) => [
      row.key,
      String(row.findings),
      String(row.analysed),
      String(row.claimed),
      String(row.narrowed),
      String(row.appeared),
      String(row.retired),
    ]),
  ]);
  if (classTable[0]) lines.push(`  ${classTable[0]}`);
  for (const row of classTable.slice(1)) lines.push(`  ${row}`);
  lines.push('');

  lines.push(`PROPOSED TASKS (${report.tasks.length}, priority order)`);
  const taskTable = columns([
    ...report.tasks.slice(0, 10).map((task) => [
      `P${task.priority}`,
      TASK_LABELS[task.kind],
      task.target.file ?? task.target.scanner ?? 'whole target',
      task.success.note,
    ]),
  ]);
  for (const row of taskTable) lines.push(`  ${row}`);
  if (report.tasks.length > 10) lines.push(`  ${report.tasks.length - 10} more, in the JSON report`);
  lines.push('');

  lines.push('BOUNDARY');
  lines.push('  did');
  for (const line of report.boundary.did) lines.push(`    ${line}`);
  lines.push('  did not do');
  for (const line of report.boundary.didNotDo) lines.push(`    ${line}`);
  lines.push('  could not analyse');
  for (const line of report.boundary.couldNotAnalyse) lines.push(`    ${line}`);
  if (report.boundary.couldNotAnalyse.length === 0) lines.push('    nothing the documents name as unanalysed');

  const opaque = report.transitions.flatMap((transition) => [
    transition.finding.title,
    transition.finding.rule ?? '',
    transition.location.base ?? '',
    transition.location.head ?? '',
    transition.reason,
    transition.evidence.base ?? '',
    transition.evidence.head ?? '',
  ]);
  return assertPresentable(lines.join('\n'), { opaque });
}
