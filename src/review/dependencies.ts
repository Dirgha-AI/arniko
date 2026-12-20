/**
 * The dependency pass as the review loop consumes it.
 *
 * `src/dependencies/osv/scan.ts` does the lockfile reading and the OSV matching.
 * This file turns that result into the three shapes a review already has:
 *
 * - an `arniko.findings/2` document, so the OSV findings go through the same
 *   normaliser, state rules and citation rules as every other scanner;
 * - a receipt record carrying the package, version, fixed version and source
 *   without losing them in a projection that has no field for them;
 * - a brief section, because a reviewer that cannot see the dependency result is
 *   being asked to review a different change than the receipt names.
 *
 * The contract document is built with `buildContractDocument`: no graph ran over
 * a lockfile, and a finding with no code location is `present` rather than a
 * reachability claim.
 */

import { digest } from '../contract/canonical.js';
import { buildContractDocument, type ContractFindingInput } from '../contract/normalise.js';
import type { ContractDocument } from '../contract/types.js';
import type { ScannerReport } from '../types/index.js';
import type { OsvFinding, OsvScanResult, OsvUnknown } from '../dependencies/osv/scan.js';
import type {
  BriefDependency,
  ReviewDependencyFinding,
  ReviewDependencyRecord,
} from './types.js';

function fixSentence(finding: OsvFinding): string {
  if (finding.fixedIn.length === 0) return 'the record names no fixed version';
  return `fixed in ${finding.fixedIn.join(', ')}`;
}

function packageLabel(finding: OsvFinding | OsvUnknown): string {
  if (!finding.package) return 'unresolved declaration';
  return `${finding.package.name}@${finding.package.version || '?'}`;
}

export function reviewDependencyFinding(finding: OsvFinding): ReviewDependencyFinding {
  return {
    id: finding.id,
    advisoryIds: [...finding.advisoryIds],
    aliases: [...finding.aliases],
    summary: finding.summary,
    severity: finding.severity,
    package: { ...finding.package },
    fixedIn: [...finding.fixedIn],
    source: finding.source,
    sourceUrl: finding.sourceUrl,
    origin: { ...finding.origin },
    state: 'present',
    reason: finding.reason,
  };
}

export function reviewDependencyUnknown(finding: OsvUnknown): ReviewDependencyFinding {
  return {
    id: finding.id,
    advisoryIds: finding.advisoryId ? [finding.advisoryId] : [],
    aliases: [],
    summary: '',
    severity: 'info',
    package: finding.package
      ? { ...finding.package }
      : { ecosystem: 'unknown', name: finding.id, version: '', purl: finding.id },
    fixedIn: [],
    source: 'osv',
    sourceUrl: null,
    origin: finding.origin ? { ...finding.origin } : null,
    state: 'unknown',
    reason: finding.detail,
  };
}

/** The OSV pass as an `arniko.findings/2` document. */
export function osvContractDocument(result: OsvScanResult): ContractDocument {
  const inputs: ContractFindingInput[] = [];

  for (const finding of result.findings) {
    inputs.push({
      tool: 'osv',
      severity: finding.severity,
      title: `${packageLabel(finding)}: ${finding.id}`,
      description:
        `${finding.package.ecosystem} package ${packageLabel(finding)} falls inside the affected set of ${finding.id}` +
        `${finding.summary ? `: ${finding.summary}` : ''}; ${fixSentence(finding)}.`,
      message: `${packageLabel(finding)} is affected by ${finding.id}`,
      file: finding.origin.file,
      category: 'dependency_vulnerability',
      ruleId: finding.id,
      remediation:
        finding.fixedIn.length > 0
          ? `Upgrade ${finding.package.name} to ${finding.fixedIn[0]} or later.`
          : undefined,
      evidence: JSON.stringify({
        source: finding.source,
        sourceUrl: finding.sourceUrl,
        advisoryIds: finding.advisoryIds,
        fixedIn: finding.fixedIn,
        matchedRanges: finding.matchedRanges,
      }),
    });
  }

  for (const unknown of result.unknown) {
    inputs.push({
      tool: 'osv',
      severity: 'info',
      title: `${packageLabel(unknown)}: ${unknown.reason}`,
      description: unknown.detail,
      message: `${packageLabel(unknown)} was not checked against OSV`,
      ...(unknown.origin ? { file: unknown.origin.file } : {}),
      category: 'dependency_unchecked',
      ruleId: unknown.reason,
      unanalysed: { kind: 'unanalysed', ref: `osv:${unknown.reason}` },
    });
  }

  const scannerStatus: ScannerReport['status'] =
    result.status === 'failed' ? 'failed' : result.status === 'skipped' ? 'skipped' : 'completed';
  const scanner: ScannerReport = {
    tool: 'osv',
    status: scannerStatus,
    durationMs: 0,
    findings: inputs.length,
    ...(result.reason !== null ? { reason: result.reason } : {}),
  };

  return buildContractDocument({
    scanId: 'review_osv',
    status: result.status === 'failed' ? 'failed' : 'completed',
    findings: inputs,
    scanners: [scanner],
    startedAt: null,
    completedAt: null,
    durationMs: null,
  });
}

/** What the receipt records, with the contract's digest so the two cannot drift. */
export function reviewDependencyRecord(result: OsvScanResult): ReviewDependencyRecord {
  const document = osvContractDocument(result);
  return {
    status: result.status,
    source: 'osv',
    contract: { document: document.schema, sha256: digest(document) },
    lockfiles: result.lockfiles.flatMap((entry) => entry.files),
    packages: result.packages,
    queried: result.queried,
    answered: result.answered,
    failed: result.failed,
    skipped: result.skipped,
    findings: result.findings.map(reviewDependencyFinding),
    unknown: result.unknown.map(reviewDependencyUnknown),
    cache: {
      offline: result.cache.offline,
      dir: result.cache.dir,
      hits: result.cache.hits,
      misses: result.cache.misses,
      staleHits: result.cache.staleHits,
      rejected: result.cache.rejected,
    },
    warnings: [...result.warnings],
    reason: result.reason,
  };
}

/** The dependency result as a brief prints it. The caller applies the cap. */
export function briefDependency(result: OsvScanResult): BriefDependency {
  const source =
    result.status === 'skipped'
      ? 'no supported lockfile'
      : `OSV · ${result.queried} package(s) queried, ${result.answered} answered, ${result.failed} failed` +
        `${result.cache.offline ? ' · offline/cache only' : ''}`;
  return {
    status: result.status,
    summary: result.reason ?? source,
    findings: result.findings.map((finding) => ({
      severity: finding.severity,
      text:
        `${packageLabel(finding)} — ${finding.id}${finding.summary ? ` (${finding.summary})` : ''} · ` +
        `${fixSentence(finding)} · ${finding.origin.file}:${finding.origin.locator} · ${finding.sourceUrl}`,
    })),
    unknown: result.unknown.map((unknown) => ({
      severity: 'info' as const,
      text: `${packageLabel(unknown)} — ${unknown.reason}: ${unknown.detail}`,
    })),
  };
}
