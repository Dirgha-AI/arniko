/**
 * The SARIF exporter, as a projection of the contract.
 *
 * SARIF 2.1.0 is an external standard Arniko projects into; it is not a shape
 * Arniko invents. `SarifExporter.export` exists for callers that hold scanner
 * `ScanResult`s and no contract document: it normalises them through
 * `buildContractDocument` and then projects, so there is exactly one place that
 * decides what a finding means. Callers that already have a document use
 * `exportContract`.
 */

import { buildContractDocument } from '../contract/normalise.js';
import { encodeRelativeUri, normaliseArtifactPath, sarifFromContract, sarifRun } from '../contract/sarif.js';
import type { ContractDocument, Severity } from '../contract/types.js';
import { normaliseSeverity } from '../scanners/contract.js';
import type { Finding } from '../orchestrator.js';
import type { ScanFinding, ScanResult } from '../types/index.js';

export type {
  SarifDocument,
  SarifProjectionOptions as SarifExportOptions,
  SarifResult,
  SarifRule,
  SarifRun,
} from '../contract/sarif.js';
import type { SarifDocument, SarifFix, SarifProjectionOptions, SarifRun } from '../contract/sarif.js';

const LEVELS: Record<Severity, 'error' | 'warning' | 'note' | 'none'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

/** The SARIF level for a severity. Kept public: the CLI's exit codes use it too. */
export function severityToLevel(severity: string): 'error' | 'warning' | 'note' | 'none' {
  return LEVELS[normaliseSeverity(severity)];
}

/** One scanner `ScanResult` as the orchestrator's internal finding shape. */
function toInternalFinding(finding: ScanFinding): Finding {
  const description = finding.description ?? finding.title;
  return {
    tool: finding.tool,
    severity: normaliseSeverity(finding.severity),
    title: finding.title,
    description,
    message: description === finding.title ? finding.title : `${finding.title}: ${description}`,
    file: finding.location?.file,
    line: finding.location?.line,
    ruleId: finding.ruleId ?? finding.id,
    cwe: finding.cwe,
    owasp: finding.owasp,
    category: finding.category,
    remediation: finding.remediation,
    ...(finding.fixes && finding.fixes.length > 0 ? { fixes: finding.fixes } : {}),
    ...(finding.unanalysed ? { unanalysed: finding.unanalysed } : {}),
    ...(finding.exclusion ? { exclusion: finding.exclusion } : {}),
  };
}

/** One scanner `ScanResult` as a contract document. */
export function contractForScan(scan: ScanResult, options: SarifProjectionOptions = {}): ContractDocument {
  const status =
    scan.status === 'completed' ? 'completed' : scan.status === 'skipped' ? 'skipped' : 'failed';
  return buildContractDocument({
    scanId: scan.scanId,
    status: scan.status === 'pending' || scan.status === 'running' ? 'running' : status === 'skipped' ? 'failed' : status,
    target: scan.target?.identifier ?? null,
    findings: scan.findings.map(toInternalFinding),
    scanners: [
      {
        tool: String(scan.tool),
        status: status === 'skipped' ? 'skipped' : status,
        durationMs: scan.durationMs ?? 0,
        findings: scan.findings.length,
        reason: scan.error ?? scan.reason,
      },
    ],
    startedAt: scan.startedAt ?? null,
    completedAt: scan.completedAt ?? null,
    durationMs: scan.durationMs ?? null,
    error: scan.error ?? null,
    engineVersion: options.toolVersion,
  });
}

/**
 * One validated rule-defined fix, ready for a SARIF result. `deletedRegion` and
 * `insertedContent` are the real span and replacement text, not the zero-width
 * data-only placeholder the dependency suggestions use. The artifact is a
 * suggestion: it does not prove that `--autofix` ran, and it is not a merge.
 */
export interface SarifRuleFix {
  findingId: string;
  file: string;
  deletedRegion: { startLine: number; startColumn: number; endLine: number; endColumn: number };
  insertedContent: string;
  description: string;
}

/** Project a document and attach rule-defined fixes by `fingerprints["arniko/finding/2"]`. */
export function sarifWithRuleFixes(
  document: ContractDocument,
  options: SarifProjectionOptions & { ruleFixes?: readonly SarifRuleFix[] } = {},
): SarifDocument {
  const sarif = sarifFromContract(document, options);
  const ruleFixes = options.ruleFixes ?? [];
  if (ruleFixes.length === 0) return sarif;
  const scanTarget = document.scan.target;
  const scanRoot = scanTarget.kind === 'path' ? scanTarget.value : null;
  const byFinding = new Map<string, SarifRuleFix[]>();
  for (const fix of ruleFixes) {
    const bucket = byFinding.get(fix.findingId) ?? [];
    bucket.push(fix);
    byFinding.set(fix.findingId, bucket);
  }
  for (const run of sarif.runs) {
    for (const result of run.results ?? []) {
      const id = result.fingerprints?.['arniko/finding/2'];
      const fixes = id ? byFinding.get(id) : undefined;
      if (!fixes || fixes.length === 0) continue;
      const added: SarifFix[] = fixes.map((fix) => ({
        description: { text: fix.description },
        artifactChanges: [
          {
            artifactLocation: { uri: encodeRelativeUri(normaliseArtifactPath(fix.file, scanRoot).path), uriBaseId: '%SRCROOT%' },
            replacements: [{ deletedRegion: fix.deletedRegion, insertedContent: { text: fix.insertedContent } }],
          },
        ],
      }));
      result.fixes = [...(result.fixes ?? []), ...added];
    }
  }
  return sarif;
}

export class SarifExporter {
  static severityToLevel = severityToLevel;

  /** Projects a contract document, the canonical path. */
  static exportContract(
    document: ContractDocument,
    options: SarifProjectionOptions = {},
  ): SarifDocument {
    return sarifFromContract(document, options);
  }

  /** Normalises scan results into the contract, then projects. */
  static export(
    scanResults: ScanResult[],
    options: SarifProjectionOptions = {},
  ): SarifDocument {
    const runs: SarifRun[] = scanResults.map((scan) => sarifRun(contractForScan(scan, options), options));
    return {
      version: '2.1.0',
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      runs,
    };
  }

  static toJson(doc: SarifDocument): string {
    return JSON.stringify(doc, null, 2);
  }

  static toBuffer(doc: SarifDocument): Buffer {
    return Buffer.from(this.toJson(doc), 'utf-8');
  }
}
