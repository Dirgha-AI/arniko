/**
 * Reading an export bundle back, to prove its figures came from its payload.
 *
 * A bundle is three files: the canonical findings, a summary and a manifest. A
 * consumer reads the summary and the manifest, not the findings, so a figure
 * that is wrong in either is worse than a missing bundle: it is a number
 * somebody will quote. This module re-derives the finding figures from the
 * canonical artifact in the same archive, checks the scanner and coverage
 * figures against the ids and groups that carry them, and checks each digest
 * the manifest names.
 *
 * When the caller still holds the contract document the bundle was built from,
 * every figure is also compared with that document. `arniko export --check`
 * always supplies it, so a number in the archive has a source outside the
 * archive. Without it the archive still has to stand on its own, and only the
 * figures its own entries can support are checked.
 */

import { createHash } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';
import {
  canonicalFindings,
  canonicalIssues,
  type CanonicalDocument,
  type CanonicalSummary,
} from '../contract/canonicalFinding.js';
import type { ContractDocument } from '../contract/types.js';
import { iterateZip } from '../dependencies/database/zip.js';
import {
  BUNDLE_ENTRIES,
  BUNDLE_SCHEMA,
  POSTSCRIPT_ENTRY,
  SUMMARY_SCHEMA,
  partialReasonsFor,
  type BundleManifest,
  type BundleSummary,
} from './bundle.js';
import {
  ATTACKER_INFLUENCED,
  POSTSCRIPT_BASIS,
  POSTSCRIPT_RESULT_VERSION,
  applyPostScripts,
  type AppliedPostScripts,
  type PostScriptCounts,
  type PostScriptDocument,
  type PostScriptRecord,
} from './postScripts.js';

/** One reason the archive is not internally consistent. `code` is finite. */
export interface BundleCheckProblem {
  code: string;
  detail: string;
}

export interface BundleCheckResult {
  /** True only when every check passed. */
  ok: boolean;
  problems: BundleCheckProblem[];
  /** The entry names found in the archive, in archive order. */
  entries: string[];
  manifest?: BundleManifest;
  summary?: BundleSummary;
  findings?: CanonicalDocument;
  postScripts?: PostScriptRecord;
}

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sha256(data: Buffer): string {
  return `sha256:${createHash('sha256').update(data).digest('hex')}`;
}

function sameJson(left: unknown, right: unknown): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string');
}

/** A figure the archive carries: a whole count, never a fraction or a negative. */
function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

/**
 * The scanner figures, against the ids that carry them.
 *
 * `requested` is the one number the archive does not carry as a list, so it is
 * checked against the other three. A scanner that is counted but not named, or
 * named but not counted, is the drift this catches.
 */
function checkScannerFigures(problems: BundleCheckProblem[], summary: BundleSummary): void {
  const scanners: unknown = summary.scanners;
  if (!isRecord(scanners)) {
    problems.push({ code: 'scanner_mismatch', detail: 'summary.scanners is not an object' });
    return;
  }
  const fields = ['requested', 'completed', 'skipped', 'failed'] as const;
  let countsOk = true;
  for (const key of fields) {
    if (!count(scanners[key])) {
      problems.push({
        code: 'scanner_mismatch',
        detail: `summary.scanners.${key}: ${String(scanners[key])} is not a whole count`,
      });
      countsOk = false;
    }
  }
  const ids: Record<'skippedIds' | 'failedIds', string[]> = { skippedIds: [], failedIds: [] };
  for (const key of ['skippedIds', 'failedIds'] as const) {
    const value = scanners[key];
    if (!strings(value)) {
      problems.push({ code: 'scanner_mismatch', detail: `summary.scanners.${key} is not a string array` });
      countsOk = false;
      continue;
    }
    ids[key] = value;
    const tally = key === 'skippedIds' ? scanners.skipped : scanners.failed;
    if (tally !== value.length) {
      problems.push({
        code: 'scanner_mismatch',
        detail: `summary.scanners.${key} names ${value.length} scanner(s); ${key === 'skippedIds' ? 'skipped' : 'failed'} is ${String(tally)}`,
      });
    }
    if (new Set(value).size !== value.length) {
      problems.push({ code: 'scanner_mismatch', detail: `summary.scanners.${key} names a scanner twice` });
    }
  }
  if (!countsOk) return;
  const total = (scanners.completed as number) + (scanners.skipped as number) + (scanners.failed as number);
  if (scanners.requested !== total) {
    problems.push({
      code: 'scanner_mismatch',
      detail: `summary.scanners.requested: ${String(scanners.requested)} is not completed + skipped + failed (${total})`,
    });
  }
}

/**
 * The coverage figures, against their own arithmetic.
 *
 * `seen` is the files the analysis saw; every one is either `indexed` or in one
 * `notAnalysed` group. A total that does not add up is a figure with no source.
 */
function checkCoverageFigures(problems: BundleCheckProblem[], summary: BundleSummary): void {
  const coverage: unknown = summary.coverage;
  if (!isRecord(coverage)) {
    problems.push({ code: 'coverage_mismatch', detail: 'summary.coverage is not an object' });
    return;
  }
  if (!count(coverage.notLocated)) {
    problems.push({
      code: 'coverage_mismatch',
      detail: `summary.coverage.notLocated: ${String(coverage.notLocated)} is not a whole count`,
    });
  }
  if (coverage.analysis === null) return;
  const analysis: unknown = coverage.analysis;
  if (!isRecord(analysis)) {
    problems.push({ code: 'coverage_mismatch', detail: 'summary.coverage.analysis is not an object or null' });
    return;
  }
  if (!count(analysis.seen) || !count(analysis.indexed)) {
    problems.push({
      code: 'coverage_mismatch',
      detail: 'summary.coverage.analysis.seen and .indexed must be whole counts',
    });
    return;
  }
  if (!isRecord(analysis.notAnalysed)) {
    problems.push({ code: 'coverage_mismatch', detail: 'summary.coverage.analysis.notAnalysed is not an object' });
    return;
  }
  let notAnalysed = 0;
  for (const [reason, value] of Object.entries(analysis.notAnalysed)) {
    if (!count(value) || value === 0) {
      problems.push({
        code: 'coverage_mismatch',
        detail: `summary.coverage.analysis.notAnalysed['${reason}']: ${String(value)} is not a positive whole count`,
      });
      return;
    }
    notAnalysed += value;
  }
  if (analysis.indexed + notAnalysed !== analysis.seen) {
    problems.push({
      code: 'coverage_mismatch',
      detail: `summary.coverage.analysis.seen: ${analysis.seen} is not indexed ${analysis.indexed} + notAnalysed ${notAnalysed}`,
    });
  }
  if (!['ready', 'failed', 'off', 'idle'].includes(String(analysis.graph))) {
    problems.push({
      code: 'coverage_mismatch',
      detail: `summary.coverage.analysis.graph: ${String(analysis.graph)} is not a known status`,
    });
  }
}

/** The analysis block `bundle.ts` writes, projected from the document's coverage. */
function analysisCoverageOf(
  document: ContractDocument,
): BundleSummary['coverage']['analysis'] {
  const analysis = document.coverage.analysis;
  if (!analysis) return null;
  const notAnalysed: Record<string, number> = {};
  for (const group of analysis.notAnalysed) notAnalysed[group.reason] = group.count;
  return {
    seen: analysis.seen,
    indexed: analysis.indexed,
    notAnalysed,
    graph: analysis.graph.status,
  };
}

/**
 * Every figure, against the document the archive was built from.
 *
 * The document is the canonical artifact for the scanner and coverage counts,
 * which the findings payload does not carry. Comparing the whole canonical
 * findings document also proves the payload is the document's projection and
 * not a hand-written copy.
 */
function checkAgainstSource(
  problems: BundleCheckProblem[],
  manifest: BundleManifest,
  summary: BundleSummary,
  findings: CanonicalDocument,
  source: ContractDocument,
  applied: AppliedPostScripts | undefined,
  compareReasons: boolean,
): void {
  const scan = source.scan;
  const compare = (where: string, actual: unknown, expected: unknown): void =>
    compareFigures(problems, where, actual, expected, 'the document it was built from');

  compare('manifest.scan.id', manifest.scan?.id, scan.id);
  compare('manifest.scan.status', manifest.scan?.status, scan.status);
  compare('manifest.scan.target', manifest.scan?.target, {
    kind: scan.target.kind,
    digest: scan.target.digest ?? null,
  });
  compare('manifest.scan.startedAt', manifest.scan?.startedAt, scan.startedAt);
  compare('manifest.scan.completedAt', manifest.scan?.completedAt, scan.completedAt);
  compare('manifest.product.contract', manifest.product?.contract, source.schema);
  compare('manifest.product.version', manifest.product?.version, source.engine.version);

  const reasons = partialReasonsFor(source, applied);
  if (compareReasons) {
    compare('manifest.partialReasons', manifest.partialReasons, reasons);
    compare('summary.partialReasons', summary.partialReasons, reasons);
    compare('manifest.completeness', manifest.completeness, reasons.length === 0 ? 'complete' : 'partial');
    compare('summary.completeness', summary.completeness, reasons.length === 0 ? 'complete' : 'partial');
  }

  compare('summary.scanId', summary.scanId, scan.id);
  compare('summary.status', summary.status, scan.status);
  compare('summary.scanners.requested', summary.scanners?.requested, source.coverage.requested);
  compare('summary.scanners.completed', summary.scanners?.completed, source.coverage.completed);
  compare('summary.scanners.skipped', summary.scanners?.skipped, source.coverage.skipped);
  compare('summary.scanners.failed', summary.scanners?.failed, source.coverage.failed);
  compare('summary.scanners.skippedIds', summary.scanners?.skippedIds, source.coverage.skippedScanners);
  compare('summary.scanners.failedIds', summary.scanners?.failedIds, source.coverage.failedScanners);
  compare('summary.coverage.notLocated', summary.coverage?.notLocated, source.coverage.notLocated);
  compare('summary.coverage.analysis', summary.coverage?.analysis, analysisCoverageOf(source));

  compare('findings', findings, canonicalFindings(source));
}

/**
 * Reads the archive into entry-name order, refusing a duplicate.
 *
 * A reader that kept the last duplicate would check one file and ship another,
 * so a repeated name is a problem in its own right.
 */
async function collect(path: string): Promise<{ entries: Map<string, Buffer>; names: string[] }> {
  const entries = new Map<string, Buffer>();
  const names: string[] = [];
  for await (const entry of iterateZip(path)) {
    names.push(entry.name);
    if (entries.has(entry.name)) throw new Error(`entry '${entry.name}' appears twice`);
    entries.set(entry.name, entry.data);
  }
  return { entries, names };
}

function parseJson(entries: Map<string, Buffer>, name: string): unknown {
  const body = entries.get(name);
  if (body === undefined) throw new Error(`entry '${name}' is missing`);
  try {
    return JSON.parse(body.toString('utf8')) as unknown;
  } catch (error) {
    throw new Error(`entry '${name}' is not JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function compareFigures(
  problems: BundleCheckProblem[],
  where: string,
  actual: unknown,
  expected: unknown,
  artifact = 'the canonical findings',
): void {
  if (!sameJson(actual, expected)) {
    problems.push({
      code: 'figure_mismatch',
      detail: `${where}: ${JSON.stringify(actual)} does not match ${artifact} ${JSON.stringify(expected)}`,
    });
  }
}

function checkCounts(
  problems: BundleCheckProblem[],
  counts: unknown,
  summary: CanonicalSummary,
): void {
  if (!isRecord(counts)) {
    problems.push({ code: 'figure_mismatch', detail: 'manifest.counts is not an object' });
    return;
  }
  for (const key of ['findings', 'claims', 'merged'] as const) {
    if (counts[key] !== summary[key]) {
      problems.push({
        code: 'figure_mismatch',
        detail: `manifest.counts.${key}: ${String(counts[key])} does not match the findings payload ${summary[key]}`,
      });
    }
  }
  for (const key of ['byKind', 'bySeverity', 'byState'] as const) {
    compareFigures(problems, `manifest.counts.${key}`, counts[key], summary[key]);
  }
}

function isPostScriptTextName(name: string): boolean {
  return /^(reports|pocs)\/[a-z0-9][a-z0-9-]{0,63}\.txt$/.test(name);
}

function checkEntries(
  problems: BundleCheckProblem[],
  manifest: BundleManifest,
  entries: Map<string, Buffer>,
): void {
  if (!Array.isArray(manifest.entries)) {
    problems.push({ code: 'entry_malformed', detail: 'manifest.entries is not an array' });
    return;
  }
  const declared = manifest.entries.map((entry) => entry.name);
  const actual = [...entries.keys()].filter((name) => name !== 'manifest.json');
  if (!sameJson([...declared].sort(), [...actual].sort())) {
    problems.push({
      code: 'entry_list_mismatch',
      detail: `manifest.entries names ${declared.join(', ') || 'nothing'}; the archive holds ${actual.join(', ') || 'nothing'}`,
    });
  }
  if (new Set(declared).size !== declared.length) {
    problems.push({ code: 'entry_malformed', detail: 'manifest.entries names an entry twice' });
  }
  for (const required of BUNDLE_ENTRIES) {
    if (required !== 'manifest.json' && !declared.includes(required)) {
      problems.push({ code: 'entry_missing', detail: `manifest.entries does not declare required '${required}'` });
    }
  }
  for (const entry of manifest.entries) {
    const body = entries.get(entry.name);
    if (body === undefined) {
      problems.push({ code: 'entry_missing', detail: `manifest names '${entry.name}' but the archive does not hold it` });
      continue;
    }
    if (entry.bytes !== body.length) {
      problems.push({
        code: 'size_mismatch',
        detail: `manifest.entries['${entry.name}'].bytes: ${entry.bytes} is not the ${body.length} bytes stored`,
      });
    }
    if (entry.sha256 !== sha256(body)) {
      problems.push({ code: 'digest_mismatch', detail: `manifest.entries['${entry.name}'].sha256 does not digest the stored bytes` });
    }
    if (isPostScriptTextName(entry.name)) {
      if (entry.mediaType !== 'text/plain') {
        problems.push({
          code: 'postscript_mislabelled',
          detail: `manifest.entries['${entry.name}'] does not declare text/plain`,
        });
      }
      if (entry.contentPolicy !== ATTACKER_INFLUENCED) {
        problems.push({
          code: 'postscript_mislabelled',
          detail: `manifest.entries['${entry.name}'] does not label its content attacker-influenced`,
        });
      }
    }
    if (entry.name === POSTSCRIPT_ENTRY && entry.contentPolicy !== ATTACKER_INFLUENCED) {
      problems.push({
        code: 'postscript_mislabelled',
        detail: `manifest.entries['${entry.name}'] does not label its content attacker-influenced`,
      });
    }
  }
}

const POSTSCRIPT_COUNT_KEYS = [
  'steps',
  'completed',
  'failed',
  'verified',
  'refuted',
  'inconclusive',
  'reports',
  'pocs',
] as const;

function samePostScriptCounts(left: PostScriptCounts, right: PostScriptCounts): boolean {
  return POSTSCRIPT_COUNT_KEYS.every((key) => left[key] === right[key]);
}

/**
 * Checks the post-script record and the text entries the manifest hashes.
 *
 * The record's counts are re-derived from its own steps, the completed
 * report and PoC steps are compared with the `reports/` and `pocs/` entries
 * actually stored, and every failed step must be named in `partialReasons`.
 * Without the source document this is the strongest check the archive can make
 * on itself; `checkExportBundle` re-applies the source when the caller has it.
 */
function checkPostScripts(
  problems: BundleCheckProblem[],
  manifest: BundleManifest,
  summary: BundleSummary,
  entries: Map<string, Buffer>,
): PostScriptRecord | undefined {
  const raw = entries.get(POSTSCRIPT_ENTRY);
  const textNames = [...entries.keys()].filter(isPostScriptTextName).sort();
  if (raw === undefined) {
    if (manifest.postScripts !== undefined || summary.postScripts !== undefined) {
      problems.push({ code: 'postscript_missing', detail: 'the manifest records post-scripts but the archive holds no record' });
    }
    if (textNames.length > 0) {
      problems.push({
        code: 'postscript_orphan',
        detail: `the archive holds ${textNames.join(', ')} with no post-script record`,
      });
    }
    return undefined;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString('utf8')) as unknown;
  } catch (error) {
    problems.push({
      code: 'postscript_malformed',
      detail: `'${POSTSCRIPT_ENTRY}' is not JSON: ${error instanceof Error ? error.message : String(error)}`,
    });
    return undefined;
  }
  if (!isRecord(parsed) || parsed.schema !== POSTSCRIPT_RESULT_VERSION) {
    problems.push({ code: 'postscript_malformed', detail: `'${POSTSCRIPT_ENTRY}' is not ${POSTSCRIPT_RESULT_VERSION}` });
    return undefined;
  }
  if (parsed.basis !== POSTSCRIPT_BASIS) {
    problems.push({
      code: 'postscript_misattributed',
      detail: `'${POSTSCRIPT_ENTRY}' does not record its verdicts as ${POSTSCRIPT_BASIS}`,
    });
  }
  if (!Array.isArray(parsed.steps) || !isRecord(parsed.counts)) {
    problems.push({ code: 'postscript_malformed', detail: `'${POSTSCRIPT_ENTRY}' has no steps or counts` });
    return undefined;
  }

  const failed: string[] = [];
  const expectedText: string[] = [];
  const counts: PostScriptCounts = {
    steps: 0,
    completed: 0,
    failed: 0,
    verified: 0,
    refuted: 0,
    inconclusive: 0,
    reports: 0,
    pocs: 0,
  };
  for (const [index, value] of parsed.steps.entries()) {
    if (!isRecord(value)) {
      problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] is not an object` });
      continue;
    }
    const id = value.id;
    const kind = value.kind;
    const status = value.status;
    if (typeof id !== 'string' || !['mark', 'report', 'poc'].includes(String(kind))) {
      problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] has no valid id and kind` });
      continue;
    }
    if (status !== 'completed' && status !== 'failed') {
      problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] has no valid status` });
      continue;
    }
    counts.steps += 1;
    if (status === 'completed') counts.completed += 1;
    else {
      counts.failed += 1;
      failed.push(id);
      if (value.reason === null || typeof value.reason !== 'string') {
        problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] failed without a reason` });
      }
    }
    if (status === 'completed' && value.reason !== null) {
      problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] completed with a failure reason` });
    }
    if (kind === 'mark') {
      const verdict = value.verdict;
      if (!['verified', 'refuted', 'inconclusive'].includes(String(verdict))) {
        problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] is a mark with no valid verdict` });
      } else if (status === 'completed') {
        counts[verdict as 'verified' | 'refuted' | 'inconclusive'] += 1;
      }
      if (typeof value.evidence !== 'string' || value.evidence.length === 0) {
        problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] is a mark with no evidence` });
      }
    } else if (status === 'completed') {
      if (kind === 'report') counts.reports += 1;
      else counts.pocs += 1;
      if (typeof value.entry !== 'string' || !isPostScriptTextName(value.entry)) {
        problems.push({ code: 'postscript_malformed', detail: `postscripts.steps[${index}] names no safe text entry` });
      } else {
        expectedText.push(value.entry);
      }
    }
  }

  if (!samePostScriptCounts(counts, parsed.counts as unknown as PostScriptCounts)) {
    problems.push({
      code: 'postscript_count_mismatch',
      detail: `'${POSTSCRIPT_ENTRY}' counts ${JSON.stringify(parsed.counts)} but its steps derive ${JSON.stringify(counts)}`,
    });
  }
  for (const [where, value] of [
    ['manifest.postScripts', manifest.postScripts],
    ['summary.postScripts', summary.postScripts],
  ] as const) {
    if (!isRecord(value)) {
      problems.push({ code: 'postscript_count_mismatch', detail: `${where} is missing or not an object` });
    } else if (!samePostScriptCounts(counts, value as unknown as PostScriptCounts)) {
      problems.push({
        code: 'postscript_count_mismatch',
        detail: `${where} ${JSON.stringify(value)} does not match the record ${JSON.stringify(counts)}`,
      });
    }
  }

  const expected = expectedText.slice().sort();
  if (!sameJson(expected, textNames)) {
    problems.push({
      code: 'postscript_entry_mismatch',
      detail: `the record names ${expected.join(', ') || 'no text entries'}; the archive holds ${textNames.join(', ') || 'none'}`,
    });
  }

  const reasonIds = (Array.isArray(manifest.partialReasons) ? manifest.partialReasons : [])
    .filter((reason): reason is string => typeof reason === 'string' && reason.startsWith('postscript_failed:'))
    .map((reason) => reason.slice('postscript_failed:'.length))
    .sort();
  if (!sameJson(failed.slice().sort(), reasonIds)) {
    problems.push({
      code: 'postscript_reason_mismatch',
      detail: `failed steps ${failed.join(', ') || 'none'} do not match partial reasons ${reasonIds.join(', ') || 'none'}`,
    });
  }

  return parsed as unknown as PostScriptRecord;
}

/**
 * The completeness a summary's own reasons imply.
 *
 * The manifest and the summary both carry the verdict and the reasons. Three
 * recorded verdicts for one question is how a partial scan gets called complete.
 */
function expectedCompleteness(reasons: string[]): 'complete' | 'partial' {
  return reasons.length === 0 ? 'complete' : 'partial';
}

function checkCompleteness(
  problems: BundleCheckProblem[],
  manifest: BundleManifest,
  summary: BundleSummary,
): void {
  for (const [where, reasons, completeness] of [
    ['manifest', manifest.partialReasons, manifest.completeness],
    ['summary', summary.partialReasons, summary.completeness],
  ] as const) {
    if (!strings(reasons)) {
      problems.push({ code: 'reasons_malformed', detail: `${where}.partialReasons is not a string array` });
      continue;
    }
    if (completeness !== expectedCompleteness(reasons)) {
      problems.push({
        code: 'completeness_mismatch',
        detail: `${where}.completeness is '${String(completeness)}' with ${reasons.length} named reason(s)`,
      });
    }
    const sorted = [...reasons].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    if (!sameJson(reasons, sorted)) {
      problems.push({ code: 'reasons_unsorted', detail: `${where}.partialReasons is not sorted` });
    }
    if (new Set(reasons).size !== reasons.length) {
      problems.push({ code: 'reasons_duplicated', detail: `${where}.partialReasons names a reason twice` });
    }
  }
  if (!sameJson(manifest.partialReasons, summary.partialReasons)) {
    problems.push({ code: 'reasons_mismatch', detail: 'manifest.partialReasons and summary.partialReasons differ' });
  }
}

/**
 * Checks every figure and digest one archive holds.
 *
 * The checks are additive: one wrong digest does not hide a wrong count, and a
 * malformed entry does not stop the others from being read. `source` is the
 * contract document the archive was built from; when it is supplied, every
 * scanner and coverage figure is checked against it as well.
 */
export async function checkExportBundle(
  path: string,
  source?: ContractDocument,
  postScripts?: PostScriptDocument,
): Promise<BundleCheckResult> {
  const problems: BundleCheckProblem[] = [];
  const add = (code: string, detail: string): void => {
    problems.push({ code, detail });
  };

  let entries: Map<string, Buffer>;
  let names: string[];
  try {
    ({ entries, names } = await collect(path));
  } catch (error) {
    add('archive_unreadable', error instanceof Error ? error.message : String(error));
    return { ok: false, problems, entries: [] };
  }

  const missing = BUNDLE_ENTRIES.filter((name) => !entries.has(name));
  if (missing.length > 0) {
    add('entry_missing', `the archive is missing ${missing.join(', ')}`);
  }
  if (missing.length > 0) return { ok: false, problems, entries: names };

  let manifest: BundleManifest;
  let summary: BundleSummary;
  let findings: CanonicalDocument;
  try {
    const rawManifest = parseJson(entries, 'manifest.json');
    const rawSummary = parseJson(entries, 'summary.json');
    const rawFindings = parseJson(entries, 'findings.json');
    if (!isRecord(rawManifest) || !isRecord(rawSummary) || !isRecord(rawFindings)) {
      add('schema_mismatch', 'one of the three entries is not a JSON object');
      return { ok: false, problems, entries: names };
    }
    manifest = rawManifest as unknown as BundleManifest;
    summary = rawSummary as unknown as BundleSummary;
    findings = rawFindings as unknown as CanonicalDocument;
  } catch (error) {
    add('entry_unreadable', error instanceof Error ? error.message : String(error));
    return { ok: false, problems, entries: names };
  }

  if (manifest.schema !== BUNDLE_SCHEMA) {
    add('schema_mismatch', `manifest.schema is '${String(manifest.schema)}', not '${BUNDLE_SCHEMA}'`);
  }
  if (summary.schema !== SUMMARY_SCHEMA) {
    add('schema_mismatch', `summary.schema is '${String(summary.schema)}', not '${SUMMARY_SCHEMA}'`);
  }

  checkEntries(problems, manifest, entries);

  const canonical = canonicalIssues(findings);
  if (canonical.length > 0) {
    add('findings_invalid', canonical.slice(0, 5).join('; '));
    if (!isRecord(findings.summary)) {
      return { ok: false, problems, entries: names, manifest, summary, findings };
    }
  }

  const postScriptRecord = checkPostScripts(problems, manifest, summary, entries);

  const payload = findings.summary;
  checkCounts(problems, manifest.counts, payload);
  compareFigures(problems, 'summary.findings', summary.findings, payload);
  checkScannerFigures(problems, summary);
  checkCoverageFigures(problems, summary);

  const ids = [manifest.scan?.id, summary.scanId, findings.scan?.id];
  if (new Set(ids).size !== 1 || typeof ids[0] !== 'string') {
    add('scan_id_mismatch', `the three entries name ${ids.map((id) => JSON.stringify(id)).join(', ')}`);
  }
  const statuses = [manifest.scan?.status, summary.status, findings.scan?.status];
  if (new Set(statuses).size !== 1) {
    add('status_mismatch', `the three entries record ${statuses.map((status) => JSON.stringify(status)).join(', ')}`);
  }
  if (manifest.product?.contract !== findings.source?.contract) {
    add('contract_mismatch', `manifest names '${String(manifest.product?.contract)}'; the payload names '${String(findings.source?.contract)}'`);
  }
  if (manifest.product?.version !== findings.source?.engine?.version) {
    add('version_mismatch', 'manifest.product.version and findings.source.engine.version differ');
  }

  checkCompleteness(problems, manifest, summary);

  if (isRecord(manifest.scanners) && isRecord(summary.scanners)) {
    for (const key of ['requested', 'completed', 'skipped', 'failed'] as const) {
      if (manifest.scanners[key] !== summary.scanners[key]) {
        add(
          'scanner_mismatch',
          `manifest.scanners.${key}: ${String(manifest.scanners[key])} does not match summary.scanners.${key}: ${String(summary.scanners[key])}`,
        );
      }
    }
  } else {
    add('scanner_mismatch', 'the manifest or the summary holds no scanner counts');
  }

  // With the source document in hand, every remaining figure has a canonical
  // artifact outside the archive. A failing canonical document is already
  // reported above, so it is not re-checked here. When the caller still holds
  // the post-script document, every record and text byte is re-derived from it.
  let applied: AppliedPostScripts | undefined;
  let compareReasons = true;
  if (source !== undefined && canonical.length === 0) {
    try {
      if (postScripts !== undefined) {
        applied = applyPostScripts(postScripts, findings);
        if (postScriptRecord === undefined) {
          add('postscript_missing', 'the source has post-scripts but the archive holds no record');
        } else {
          compareFigures(problems, 'postscripts record', postScriptRecord, applied.record, 'the post-script document');
        }
        const expectedNames = applied.entries.map((entry) => entry.name).sort();
        const actualNames = names.filter(isPostScriptTextName).sort();
        if (!sameJson(expectedNames, actualNames)) {
          add(
            'postscript_entry_mismatch',
            `the post-script document derives ${expectedNames.join(', ') || 'no text entries'}; the archive holds ${actualNames.join(', ') || 'none'}`,
          );
        }
        for (const entry of applied.entries) {
          const body = entries.get(entry.name);
          if (body === undefined) {
            add('postscript_entry_missing', `the post-script document derives '${entry.name}', which the archive lacks`);
          } else if (body.toString('utf8') !== entry.text) {
            add('postscript_entry_mismatch', `'${entry.name}' does not hold the text the post-script document derives`);
          }
        }
      } else if (postScriptRecord !== undefined) {
        // The archive carries post-scripts and the caller did not supply the
        // document they came from. The archive-side checks above stand; the
        // completeness comparison would need the source steps, so it is skipped.
        compareReasons = false;
      }
      checkAgainstSource(problems, manifest, summary, findings, source, applied, compareReasons);
    } catch (error) {
      add('source_invalid', error instanceof Error ? error.message : String(error));
    }
  }

  return {
    ok: problems.length === 0,
    problems,
    entries: names,
    manifest,
    summary,
    findings,
    postScripts: postScriptRecord,
  };
}
