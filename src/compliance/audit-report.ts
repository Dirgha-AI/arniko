/**
 * The auditor-facing compliance document.
 *
 * A scan answers "what did the scanners find in this tree". An auditor asks a
 * different question: for each control this framework holds me to, what
 * evidence do you have, and what evidence do you not have. This module answers
 * the second question from a contract document, and it is written so that an
 * absent answer cannot read as a good one:
 *
 * - A finding the table does not cover is listed as unmapped, with the keys the
 *   lookup tried. It is never dropped and never counted as clear.
 * - A framework with no mapped findings says how many findings were examined
 *   and which scanner classes never ran. A missing scanner is reported as a gap
 *   in coverage, not as an absence of findings.
 * - A scan that did not complete produces a document that says so at the top.
 * - No sentence in the output calls anything compliant, passed or clean.
 *
 * The counts are checked against each other before the document is returned. If
 * a finding would be counted in neither the mapped set nor the unmapped set, the
 * build fails rather than shipping a smaller number that looks like success.
 */

import { assertContractDocument } from '../contract/validate.js';
import {
  FRAMEWORKS,
  FRAMEWORK_LABELS,
  MAPPING_VERSION,
  clauseFor,
  mapFinding,
  mappingFor,
  type ControlClause,
  type Framework,
} from './control-mappings.js';
import type {
  ContractDocument,
  ContractFinding,
  Coverage,
  FindingState,
  ScanRecord,
  ScannerEntry,
  Severity,
} from '../contract/types.js';

export const COMPLIANCE_REPORT_SCHEMA = 'arniko.compliance-report/1';

export interface ReportFinding {
  id: string;
  scanner: string;
  rule: string | null;
  title: string;
  severity: Severity;
  state: FindingState;
  cwe: string | null;
  category: string | null;
  /** `path/to/file.ts:42`, or null when the scanner gave no location. */
  location: string | null;
}

export interface ControlEvidence {
  control: string;
  /** The clause text and source, where the crew holds the instrument's wording. */
  clause: ControlClause | null;
  findings: ReportFinding[];
}

export interface FrameworkSection {
  framework: Framework;
  label: string;
  controls: ControlEvidence[];
  /** Findings that carry at least one control in this framework. */
  mappedFindings: number;
  /** Findings with an entry that names no control in this framework. */
  notMappedFindings: number;
  /** Findings the table has no entry for at all: unmapped everywhere. */
  unmappedFindings: number;
  /** The two kinds of omission, listed by id so an auditor can pull the record. */
  notMapped: Array<{ id: string; reason: 'no_control_for_this_framework' }>;
  unmapped: Array<{ id: string; reason: 'no_control_mapping' }>;
}

export interface UnmappedFinding extends ReportFinding {
  /** The finding fields the lookup read, in the order it read them. */
  keysTried: string[];
  reason: 'no_control_mapping';
}

export interface ReportEvidence {
  findings: number;
  /** Findings mapped in at least one requested framework. */
  mappedInSomeFramework: number;
  /** Findings the table has no entry for at all. */
  unmapped: number;
  /**
   * Findings that matched an entry which names no control in the frameworks
   * this document reports. Zero for the full set today, and the line that keeps
   * the three counts adding up when a caller asks for a subset.
   */
  notMappedInRequestedFrameworks: number;
  /** Findings whose state is `unknown`: the analysis did not reach them. */
  unanalysed: number;
  /** True when every requested scanner completed. */
  coverageComplete: boolean;
}

export interface ComplianceReport {
  /** The shape's own name and version. There is no published JSON Schema file for it. */
  schema: typeof COMPLIANCE_REPORT_SCHEMA;
  mappings: typeof MAPPING_VERSION;
  scan: ScanRecord;
  coverage: Coverage;
  /** Each scanner's outcome, so a reader can see which classes informed the map. */
  scanners: ScannerEntry[];
  evidence: ReportEvidence;
  frameworks: FrameworkSection[];
  unmappedFindings: UnmappedFinding[];
  /** What a reader must not conclude from this document, in plain sentences. */
  limits: string[];
}

const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function bySeverityThenId(a: ReportFinding, b: ReportFinding): number {
  const severity = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
  return severity !== 0 ? severity : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function reportFinding(finding: ContractFinding): ReportFinding {
  return {
    id: finding.id,
    scanner: finding.scanner,
    rule: finding.rule,
    title: finding.title,
    severity: finding.severity,
    state: finding.state,
    cwe: finding.cwe,
    category: finding.category,
    location:
      finding.location === null
        ? null
        : `${finding.location.file}:${finding.location.line ?? '?'}`,
  };
}

/** The fields the lookup reads, in its order, keeping only the ones the finding has. */
function keysTried(finding: ContractFinding): string[] {
  return [finding.cwe, finding.rule, finding.category, finding.scanner].filter(
    (key): key is string => typeof key === 'string' && key.trim() !== '',
  );
}

function limitsFor(document: ContractDocument, evidence: ReportEvidence): string[] {
  const limits: string[] = [];

  if (document.scan.status !== 'completed') {
    limits.push(
      `The scan itself ended as '${document.scan.status}'. ` +
        ended(document.scan.error) +
        'Nothing below describes an analysis that finished.',
    );
  }

  for (const scanner of document.scanners) {
    if (scanner.status === 'failed') {
      limits.push(
        `Scanner '${scanner.id}' failed (${scanner.failureKind ?? 'reason not recorded'}). ` +
          ended(scanner.reason) +
          'Findings it would have produced are absent, so a control with no finding here may still be exercised by that class.',
      );
    }
    if (scanner.status === 'skipped') {
      limits.push(
        `Scanner '${scanner.id}' did not run (${scanner.skipReason ?? 'reason not recorded'}). ` +
          ended(scanner.reason) +
          'Its classes are unrepresented in this document.',
      );
    }
  }

  if (evidence.unanalysed > 0) {
    limits.push(
      `${count(evidence.unanalysed, 'finding')} of ${evidence.findings} have state 'unknown': the analysis did not reach them. Their controls are listed without a determination.`,
    );
  }

  if (document.coverage.requested === 0) {
    limits.push('No scanner was requested, so this document has no evidence to map.');
  }

  limits.push(
    'This document maps findings to the controls an auditor will ask about. It does not assess the control, and no row here states that a control is met.',
  );
  return limits;
}

/**
 * Builds the document. The contract is validated first, so a hand-edited or
 * truncated scan file fails here instead of reading as a scan with no findings.
 */
export function buildComplianceReport(
  document: ContractDocument,
  options: { frameworks?: readonly Framework[] } = {},
): ComplianceReport {
  assertContractDocument(document);

  // A repeated name would collect the same finding twice and then fail the
  // conservation check with a message about counts rather than about the typo.
  const frameworks = [...new Set(options.frameworks ?? FRAMEWORKS)];
  const unknown = frameworks.filter((framework) => !FRAMEWORKS.includes(framework));
  if (unknown.length > 0) {
    throw new Error(`unknown framework: ${unknown.join(', ')}; known: ${FRAMEWORKS.join(', ')}`);
  }

  const perFramework = new Map<
    Framework,
    {
      controls: Map<string, ReportFinding[]>;
      notMapped: Array<{ id: string; reason: 'no_control_for_this_framework' }>;
      unmapped: Array<{ id: string; reason: 'no_control_mapping' }>;
      mappedFindings: number;
    }
  >();
  for (const framework of frameworks) {
    perFramework.set(framework, { controls: new Map(), notMapped: [], unmapped: [], mappedFindings: 0 });
  }

  const unmappedFindings: UnmappedFinding[] = [];
  let mappedInSomeFramework = 0;
  let unanalysed = 0;

  for (const finding of document.findings) {
    if (finding.state === 'unknown') unanalysed += 1;
    const ref = reportFinding(finding);
    const mapped = mapFinding(
      { cwe: finding.cwe, ruleId: finding.rule, category: finding.category, tool: finding.scanner },
      frameworks,
    );
    const entry = mappingFor({
      cwe: finding.cwe,
      ruleId: finding.rule,
      category: finding.category,
      tool: finding.scanner,
    });

    if (mapped.length > 0) mappedInSomeFramework += 1;

    if (entry === null) {
      unmappedFindings.push({ ...ref, keysTried: keysTried(finding), reason: 'no_control_mapping' });
    }

    for (const framework of frameworks) {
      const section = perFramework.get(framework);
      if (!section) continue;
      const controls = mapped.filter((m) => m.framework === framework).flatMap((m) => [...m.controls]);

      if (controls.length > 0) {
        section.mappedFindings += 1;
        for (const control of new Set(controls)) {
          const list = section.controls.get(control) ?? [];
          list.push(ref);
          section.controls.set(control, list);
        }
      } else if (entry === null) {
        section.unmapped.push({ id: finding.id, reason: 'no_control_mapping' });
      } else {
        section.notMapped.push({ id: finding.id, reason: 'no_control_for_this_framework' });
      }
    }
  }

  const sections: FrameworkSection[] = frameworks.map((framework) => {
    const section = perFramework.get(framework);
    if (!section) throw new Error(`framework ${framework} was not collected`);

    // Conservation: every finding is in exactly one of the three buckets.
    const accounted = section.mappedFindings + section.notMapped.length + section.unmapped.length;
    if (accounted !== document.findings.length) {
      throw new Error(
        `framework ${framework}: ${accounted} findings accounted for, ${document.findings.length} in the document`,
      );
    }

    const controls = [...section.controls.entries()]
      .map(([control, findings]) => ({
        control,
        clause: clauseFor(framework, control),
        findings: [...findings].sort(bySeverityThenId),
      }))
      .sort((a, b) => (a.control < b.control ? -1 : a.control > b.control ? 1 : 0));

    return {
      framework,
      label: FRAMEWORK_LABELS[framework],
      controls,
      mappedFindings: section.mappedFindings,
      notMappedFindings: section.notMapped.length,
      unmappedFindings: section.unmapped.length,
      notMapped: section.notMapped,
      unmapped: section.unmapped,
    };
  });

  unmappedFindings.sort(bySeverityThenId);

  const evidence: ReportEvidence = {
    findings: document.findings.length,
    mappedInSomeFramework,
    unmapped: unmappedFindings.length,
    notMappedInRequestedFrameworks: document.findings.length - mappedInSomeFramework - unmappedFindings.length,
    unanalysed,
    // Zero requested is not complete cover: nothing ran, so nothing was covered.
    coverageComplete:
      document.coverage.requested > 0 &&
      document.coverage.failed === 0 &&
      document.coverage.skipped === 0,
  };

  return {
    schema: COMPLIANCE_REPORT_SCHEMA,
    mappings: MAPPING_VERSION,
    scan: document.scan,
    coverage: document.coverage,
    scanners: document.scanners,
    evidence,
    frameworks: sections,
    unmappedFindings,
    limits: limitsFor(document, evidence),
  };
}

/** `1 finding`, `3 findings`. A count read aloud has to agree with its noun. */
function count(n: number, noun: string, plural = `${noun}s`): string {
  return `${n} ${n === 1 ? noun : plural}`;
}

/** A scanner's own reason, ended so it does not run into the next sentence. */
function ended(reason: string | null): string {
  if (!reason) return '';
  return /[.!?]$/.test(reason.trim()) ? `${reason.trim()} ` : `${reason.trim()}. `;
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

/**
 * The document as Markdown, for an evidence pack.
 *
 * Sections run worst-first: what the run did not cover, then what the table
 * could not place, then the controls. A reader who stops after the first screen
 * has read the gaps rather than the good news.
 */
export function renderComplianceMarkdown(report: ComplianceReport): string {
  const lines: string[] = [];
  const target = report.scan.target.value ?? '(target not recorded)';

  lines.push(`# Control mapping: ${escapeCell(target)}`, '');
  lines.push(
    `Scan \`${report.scan.id}\` ran against ${escapeCell(target)}.` +
      ` It started ${report.scan.startedAt ?? 'at a time the record does not name'} and ended ${report.scan.completedAt ?? 'without a recorded end'}.`,
  );
  lines.push(
    `The mapping table is \`${report.mappings}\`. Frameworks in this document: ${report.frameworks.map((section) => section.framework).join(', ')}.`,
  );
  lines.push('');

  lines.push('## Limits of this document', '');
  for (const limit of report.limits) lines.push(`- ${limit}`);
  lines.push('');

  lines.push('## Scan coverage', '');
  lines.push(
    `${count(report.coverage.requested, 'scanner')} ${report.coverage.requested === 1 ? 'was' : 'were'} requested. ` +
      `${report.coverage.completed} completed, ${report.coverage.failed} failed, ${report.coverage.skipped} did not run.`,
  );
  lines.push('');
  lines.push('| Scanner | Status | Findings | Reason |');
  lines.push('| --- | --- | --- | --- |');
  for (const scanner of report.scanners) {
    const detail = scanner.reason ?? scanner.failureKind ?? scanner.skipReason ?? '-';
    lines.push(
      `| ${escapeCell(scanner.id)} | ${scanner.status} | ${scanner.findings} | ${escapeCell(detail)} |`,
    );
  }
  lines.push('');

  lines.push('## Findings examined', '');
  lines.push(
    `${count(report.evidence.findings, 'finding')} were examined. ${report.evidence.mappedInSomeFramework} mapped to at least one control in this document. ` +
      `${report.evidence.unmapped} had no entry in the table. ` +
      (report.evidence.notMappedInRequestedFrameworks > 0
        ? `${report.evidence.notMappedInRequestedFrameworks} matched an entry that names no control in the frameworks shown here. `
        : '') +
      `${report.evidence.unanalysed} were not analysed.`,
  );
  lines.push('');

  lines.push('## Findings with no mapping', '');
  if (report.unmappedFindings.length === 0) {
    lines.push(
      report.evidence.findings === 0
        ? 'No findings were examined, so there is nothing to place. This is not a finding that the tree is free of weakness.'
        : `Every one of the ${report.evidence.findings} findings matched an entry in \`${report.mappings}\`.` +
            (report.evidence.coverageComplete
              ? ''
              : ' That is a statement about the table, not about the tree: see the coverage gaps above.'),
    );
    lines.push('');
  } else {
    lines.push(
      `${count(report.unmappedFindings.length, 'finding')} ${report.unmappedFindings.length === 1 ? 'has' : 'have'} no entry in the mapping table. The fields the lookup read are listed with each, so the missing entry can be written.`,
    );
    lines.push('');
    lines.push('| Severity | Scanner | Rule | Title | Location | CWE | Keys tried |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const finding of report.unmappedFindings) {
      lines.push(
        `| ${finding.severity} | ${escapeCell(finding.scanner)} | ${escapeCell(finding.rule ?? '-')} | ${escapeCell(finding.title)} | ${escapeCell(finding.location ?? '-')} | ${escapeCell(finding.cwe ?? '-')} | ${escapeCell(finding.keysTried.join(', '))} |`,
      );
    }
    lines.push('');
  }

  for (const section of report.frameworks) {
    lines.push(`## ${section.label}`, '');
    if (section.controls.length === 0) {
      lines.push(
        `No control in ${section.label} was reached. ${section.mappedFindings} of ${report.evidence.findings} findings mapped here` +
          (report.evidence.findings === 0
            ? '; the scan produced no findings, which is not a determination that the tree has none.'
            : '.'),
      );
      lines.push('');
      continue;
    }
    lines.push(
      `${section.mappedFindings} of ${count(report.evidence.findings, 'finding')} mapped to ${count(section.controls.length, 'control')}. ` +
        `${section.notMappedFindings} matched an entry that names no control in this framework, and ${section.unmappedFindings} had no mapping at all.`,
    );
    lines.push('');
    lines.push('| Control | Findings | Highest severity | Reference |');
    lines.push('| --- | --- | --- | --- |');
    for (const entry of section.controls) {
      const highest = entry.findings[0]?.severity ?? '-';
      const reference = entry.findings
        .map((finding) => `${escapeCell(finding.rule ?? finding.title)} at ${escapeCell(finding.location ?? 'no location')}`)
        .join('; ');
      lines.push(`| ${entry.control} | ${entry.findings.length} | ${highest} | ${reference} |`);
    }
    lines.push('');

    const clauses = section.controls.filter((entry) => entry.clause !== null);
    if (clauses.length > 0) {
      lines.push('The clauses this section cites:');
      lines.push('');
      for (const entry of clauses) {
        lines.push(`- ${entry.clause?.ref} ([source](${entry.clause?.source}))`);
      }
      lines.push('');
    }
  }

  lines.push('## What this document does not say', '');
  lines.push(
    'A mapped finding is evidence to take to an auditor. The control it names may be met by other means, and this document does not assess that.',
  );
  lines.push(
    'A control with no row has no finding in this scan. That is not a statement that the control is satisfied.',
  );
  lines.push('');

  return lines.join('\n');
}

/** One block for a terminal: coverage, the unmapped count, then one line per framework. */
export function renderComplianceSummary(report: ComplianceReport): string {
  const lines: string[] = [];
  lines.push(
    `${report.coverage.completed}/${report.coverage.requested} scanners completed, ${report.coverage.failed} failed, ${report.coverage.skipped} skipped` +
      (report.evidence.coverageComplete ? '' : ' (coverage incomplete)'),
  );
  lines.push(
    `${report.evidence.findings} findings: ${report.evidence.mappedInSomeFramework} mapped, ${report.evidence.unmapped} with no entry in the table, ` +
      `${report.evidence.notMappedInRequestedFrameworks} with no control in the frameworks shown, ${report.evidence.unanalysed} not analysed`,
  );
  for (const section of report.frameworks) {
    lines.push(
      `  ${section.framework}: ${section.controls.length} controls, ${section.mappedFindings} findings` +
        (section.notMappedFindings > 0 ? `, ${section.notMappedFindings} with no control in this framework` : ''),
    );
  }
  return lines.join('\n');
}
