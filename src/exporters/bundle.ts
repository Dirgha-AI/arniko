/**
 * The export bundle: one ZIP a customer can hand to somebody else.
 *
 * The archive carries the canonical findings, a machine-readable summary and a
 * share-safe manifest. The manifest names no finding text and no host path, so
 * it can travel on its own. The other two entries hold the findings and their
 * coverage.
 *
 * Completeness is derived from evidence, never asserted. A bundle is complete
 * only when the scan completed and every requested scanner completed. A failed
 * scanner, a skipped scanner, a failed code analysis or a scan that never
 * finished marks the bundle partial, and `partialReasons` says which. An
 * invalid contract document throws before a byte is produced: a bundle that a
 * consumer cannot parse is worse than no bundle.
 */

import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { canonicalJsonPretty } from '../contract/canonical.js';
import {
  assertCanonicalDocument,
  canonicalFindings,
  type CanonicalDocument,
  type CanonicalSummary,
} from '../contract/canonicalFinding.js';
import { assertContractDocument } from '../contract/validate.js';
import type { ContractDocument, GraphCoverage } from '../contract/types.js';
import {
  ATTACKER_INFLUENCED,
  applyPostScripts,
  type AppliedPostScripts,
  type PostScriptCounts,
  type PostScriptDocument,
} from './postScripts.js';
import { zipBuffer, type ZipInput } from './zipWrite.js';

export const BUNDLE_SCHEMA = 'arniko.export-bundle/1';
export const SUMMARY_SCHEMA = 'arniko.export-summary/1';

/** The three entries every bundle carries, in the order the archive stores them. */
export const BUNDLE_ENTRIES = ['findings.json', 'manifest.json', 'summary.json'] as const;

/** The fourth entry, present when the export was given post-scripts. */
export const POSTSCRIPT_ENTRY = 'postscripts.json';

export type BundleCompleteness = 'complete' | 'partial';

export interface BundleManifestEntry {
  name: string;
  bytes: number;
  sha256: string;
  /**
   * Present on entries the product did not author. Report and PoC text is
   * stored as UTF-8 and never executed, so the reader is told before opening it.
   */
  mediaType?: 'application/json' | 'text/plain';
  contentPolicy?: typeof ATTACKER_INFLUENCED;
}

export interface BundleManifest {
  schema: typeof BUNDLE_SCHEMA;
  product: {
    name: 'arniko';
    version: string;
    /** The contract the payload was projected from. */
    contract: ContractDocument['schema'];
  };
  scan: {
    id: string;
    status: ContractDocument['scan']['status'];
    /**
     * The kind and resolved digest only. The target's value is omitted: an
     * export leaves this host, and a path can name a user or a directory tree.
     */
    target: { kind: ContractDocument['scan']['target']['kind']; digest: string | null };
    startedAt: string | null;
    completedAt: string | null;
  };
  completeness: BundleCompleteness;
  /** Finite codes, sorted. Empty exactly when the bundle is complete. */
  partialReasons: string[];
  counts: {
    findings: number;
    claims: number;
    merged: number;
    byKind: CanonicalSummary['byKind'];
    bySeverity: CanonicalSummary['bySeverity'];
    byState: CanonicalSummary['byState'];
  };
  scanners: {
    requested: number;
    completed: number;
    skipped: number;
    failed: number;
  };
  /**
   * The payload entries and their digests. The manifest is not in this list:
   * an entry cannot contain its own digest.
   */
  entries: BundleManifestEntry[];
  /**
   * Present when post-scripts were supplied. Counts only: the record with its
   * evidence is `postscripts.json`, and the report and PoC text is in `reports/`
   * and `pocs/`.
   */
  postScripts?: PostScriptCounts;
}

export interface BundleSummary {
  schema: typeof SUMMARY_SCHEMA;
  scanId: string;
  status: ContractDocument['scan']['status'];
  completeness: BundleCompleteness;
  partialReasons: string[];
  findings: CanonicalSummary;
  scanners: {
    requested: number;
    completed: number;
    skipped: number;
    failed: number;
    skippedIds: string[];
    failedIds: string[];
  };
  /**
   * Coverage in numbers. The per-file lists are not copied: an export is a
   * shareable artifact, and the manifest is the entry that names nothing else.
   */
  coverage: {
    notLocated: number;
    analysis: null | {
      seen: number;
      indexed: number;
      notAnalysed: Record<string, number>;
      graph: GraphCoverage['status'];
    };
  };
  /** Present when post-scripts were supplied, including when every step failed. */
  postScripts?: PostScriptCounts;
}

export interface ExportBundle {
  /** The ZIP, ready to write or stream. */
  bytes: Buffer;
  manifest: BundleManifest;
  summary: BundleSummary;
  findings: CanonicalDocument;
  entries: BundleManifestEntry[];
  /** Present when the export was given post-scripts. */
  postScripts?: AppliedPostScripts;
}

function jsonBytes(value: unknown): Buffer {
  return Buffer.from(`${canonicalJsonPretty(value)}\n`, 'utf8');
}

function sha256(data: Buffer): string {
  return `sha256:${createHash('sha256').update(data).digest('hex')}`;
}

/**
 * Why this bundle is partial.
 *
 * The codes are finite so a consumer can branch on them. A skipped scanner
 * counts: the scan did not examine everything it promised, and a bundle that
 * read as complete would hide that.
 */
export function partialReasonsFor(
  document: ContractDocument,
  postScripts?: AppliedPostScripts,
): string[] {
  const reasons: string[] = [];
  if (document.scan.status !== 'completed') reasons.push(`scan_${document.scan.status}`);
  for (const scanner of document.scanners) {
    if (scanner.status === 'failed') reasons.push(`scanner_failed:${scanner.id}`);
    if (scanner.status === 'skipped') reasons.push(`scanner_skipped:${scanner.id}`);
  }
  if (document.coverage.analysis?.graph.status === 'failed') reasons.push('analysis_failed');
  if (postScripts) {
    for (const step of postScripts.record.steps) {
      if (step.status === 'failed') reasons.push(`postscript_failed:${step.id}`);
    }
  }
  return reasons.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function scannerCounts(document: ContractDocument): BundleManifest['scanners'] {
  return {
    requested: document.coverage.requested,
    completed: document.coverage.completed,
    skipped: document.coverage.skipped,
    failed: document.coverage.failed,
  };
}

function coverageOf(document: ContractDocument): BundleSummary['coverage'] {
  const analysis = document.coverage.analysis;
  if (!analysis) return { notLocated: document.coverage.notLocated, analysis: null };
  const notAnalysed: Record<string, number> = {};
  for (const group of analysis.notAnalysed) notAnalysed[group.reason] = group.count;
  return {
    notLocated: document.coverage.notLocated,
    analysis: {
      seen: analysis.seen,
      indexed: analysis.indexed,
      notAnalysed,
      graph: analysis.graph.status,
    },
  };
}

/**
 * Builds the archive from one validated contract document.
 *
 * Throws `ContractValidationError` on an invalid document and
 * `CanonicalValidationError` on a canonical projection that fails its own
 * invariants. Neither case produces partial bytes.
 */
export function buildExportBundle(
  document: ContractDocument,
  postScripts?: PostScriptDocument,
): ExportBundle {
  assertContractDocument(document);
  const findings = canonicalFindings(document);
  assertCanonicalDocument(findings);

  const applied = postScripts ? applyPostScripts(postScripts, findings) : undefined;
  const partialReasons = partialReasonsFor(document, applied);
  const completeness: BundleCompleteness = partialReasons.length === 0 ? 'complete' : 'partial';
  const counts = findings.summary;

  const summary: BundleSummary = {
    schema: SUMMARY_SCHEMA,
    scanId: document.scan.id,
    status: document.scan.status,
    completeness,
    partialReasons,
    findings: counts,
    scanners: {
      ...scannerCounts(document),
      skippedIds: [...document.coverage.skippedScanners],
      failedIds: [...document.coverage.failedScanners],
    },
    coverage: coverageOf(document),
  };
  if (applied) summary.postScripts = applied.counts;

  const findingsBytes = jsonBytes(findings);
  const summaryBytes = jsonBytes(summary);
  const payload: ZipInput[] = [
    { name: 'findings.json', data: findingsBytes },
    { name: 'summary.json', data: summaryBytes },
  ];
  const extraManifest: BundleManifestEntry[] = [];
  if (applied) {
    const recordBytes = jsonBytes(applied.record);
    payload.push({ name: POSTSCRIPT_ENTRY, data: recordBytes });
    extraManifest.push({
      name: POSTSCRIPT_ENTRY,
      bytes: recordBytes.length,
      sha256: sha256(recordBytes),
      mediaType: 'application/json',
      contentPolicy: ATTACKER_INFLUENCED,
    });
    for (const entry of applied.entries) {
      const data = Buffer.from(entry.text, 'utf8');
      payload.push({ name: entry.name, data });
      extraManifest.push({
        name: entry.name,
        bytes: data.length,
        sha256: sha256(data),
        mediaType: 'text/plain',
        contentPolicy: ATTACKER_INFLUENCED,
      });
    }
  }

  const entries: BundleManifestEntry[] = [
    {
      name: 'findings.json',
      bytes: findingsBytes.length,
      sha256: sha256(findingsBytes),
    },
    {
      name: 'summary.json',
      bytes: summaryBytes.length,
      sha256: sha256(summaryBytes),
    },
    ...extraManifest,
  ];

  const manifest: BundleManifest = {
    schema: BUNDLE_SCHEMA,
    product: { name: 'arniko', version: document.engine.version, contract: document.schema },
    scan: {
      id: document.scan.id,
      status: document.scan.status,
      target: { kind: document.scan.target.kind, digest: document.scan.target.digest ?? null },
      startedAt: document.scan.startedAt,
      completedAt: document.scan.completedAt,
    },
    completeness,
    partialReasons,
    counts: {
      findings: counts.findings,
      claims: counts.claims,
      merged: counts.merged,
      byKind: counts.byKind,
      bySeverity: counts.bySeverity,
      byState: counts.byState,
    },
    scanners: scannerCounts(document),
    entries,
  };
  if (applied) manifest.postScripts = applied.counts;

  const archive: ZipInput[] = [
    { name: 'findings.json', data: findingsBytes },
    { name: 'manifest.json', data: jsonBytes(manifest) },
    { name: 'summary.json', data: summaryBytes },
    ...payload.filter((entry) => entry.name !== 'findings.json' && entry.name !== 'summary.json'),
  ];
  return { bytes: zipBuffer(archive), manifest, summary, findings, entries, postScripts: applied };
}

/**
 * Builds the bundle and writes it. Returns what was written.
 */
export function writeExportBundle(
  path: string,
  document: ContractDocument,
  postScripts?: PostScriptDocument,
): ExportBundle {
  const bundle = buildExportBundle(document, postScripts);
  writeFileSync(path, bundle.bytes);
  return bundle;
}
