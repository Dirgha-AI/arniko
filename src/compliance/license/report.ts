/**
 * The licence report as a person reads it: a terminal summary, a full Markdown
 * artefact and the JSON a pipeline consumes.
 *
 * Two rules from the rest of the product carry here. A count is never printed
 * without the class it counts, so `3` is always `3 copyleft` rather than a
 * number a reader can take for good news. And the per-component table always
 * carries both expressions, the normalized one the policy judged and the
 * original one the manifest wrote, so a normalization can be checked rather
 * than trusted.
 */

import { LICENSE_CLASSES, type LicenseClassCounts, type LicenseComponent, type LicenseReport } from './analyze.js';
import type { LicensePolicyDecision } from './policy.js';

/**
 * The decision a report renders. The policy engine adds `status` (`pass`,
 * `warn`, `fail`, `error`); the standalone licence policy does not, so the
 * renderer falls back to `outcome` and the two commands read the same way.
 */
type RenderedDecision = Omit<LicensePolicyDecision, 'schema'> & {
  schema?: string;
  status?: 'pass' | 'warn' | 'fail' | 'error';
};

function decisionLabel(decision: RenderedDecision): string {
  return decision.status ?? decision.outcome;
}

function escapeMarkdown(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function count(n: number, noun: string): string {
  return `${n} ${n === 1 ? noun : `${noun}s`}`;
}

function classLine(counts: LicenseClassCounts): string {
  return LICENSE_CLASSES.map((licenseClass) => `${licenseClass} ${counts[licenseClass]}`).join(' · ');
}

function totalOf(counts: LicenseClassCounts): number {
  return LICENSE_CLASSES.reduce((sum, licenseClass) => sum + counts[licenseClass], 0);
}

function componentLabel(component: LicenseComponent): string {
  return `${component.name}@${component.version}`;
}

function classLabel(component: LicenseComponent): string {
  const flags: string[] = [];
  if (component.deprecated.length > 0) flags.push('deprecated');
  if (component.original.length === 0) flags.push('no licence');
  return flags.length === 0 ? component.class : `${component.class} (${flags.join(', ')})`;
}

function originalLabel(component: LicenseComponent): string {
  return component.original.length === 0 ? '(none stated)' : component.original.join(' AND ');
}

function normalizedLabel(component: LicenseComponent): string {
  return component.normalized === '' ? '(unparsed)' : component.normalized;
}

export function renderLicenseSummary(report: LicenseReport, decision?: RenderedDecision): string {
  const lines: string[] = [];
  const { counts } = report;
  lines.push(`Licence compliance: ${report.root.name}@${report.root.version}`);
  lines.push(
    `  ${count(counts.components, 'component')} (${totalOf(counts.byScope.runtime)} runtime, ` +
      `${totalOf(counts.byScope.dev)} dev): ${classLine(counts.byClass)}`,
  );
  lines.push(`  runtime: ${classLine(counts.byScope.runtime)}`);
  if (totalOf(counts.byScope.dev) > 0) {
    lines.push(`  dev:     ${classLine(counts.byScope.dev)}`);
  }
  const notes: string[] = [];
  if (counts.deprecated > 0) notes.push(`${count(counts.deprecated, 'component')} use a deprecated SPDX id`);
  if (counts.withoutLicence > 0) notes.push(`${counts.withoutLicence} state no licence`);
  if (counts.malformed > 0) notes.push(`${counts.malformed} could not be parsed`);
  if (notes.length > 0) lines.push(`  ${notes.join(' · ')}`);
  if (counts.unresolved > 0 || counts.unreadableSources > 0) {
    const coverage: string[] = [];
    if (counts.unresolved > 0) coverage.push(`${count(counts.unresolved, 'dependency')} unresolved`);
    if (counts.unreadableSources > 0) coverage.push(`${count(counts.unreadableSources, 'SBOM source')} unreadable`);
    lines.push(`  coverage: ${coverage.join(' · ')}`);
  }

  if (decision) {
    lines.push('');
    lines.push(
      `Policy ${decision.policyPath ?? '(built-in)'}: ${decisionLabel(decision)} (exit ${decision.exitCode})`,
    );
    lines.push(
      `  ${decision.counts.allow} allowed · ${decision.counts.review} review · ${decision.counts.deny} denied · ${decision.counts.notJudged} not judged` +
        (decision.counts.boundaryExceptionsApplied > 0
          ? ` · ${count(decision.counts.boundaryExceptionsApplied, 'boundary exception')} applied`
          : ''),
    );
    for (const error of decision.errors) lines.push(`  error: ${error.detail}`);
    for (const warning of decision.warnings) lines.push(`  warning: ${warning}`);
  }

  for (const warning of report.warnings) lines.push(`  note: ${warning}`);
  return lines.join('\n');
}

function clip(text: string, width: number): string {
  return text.length <= width ? text : `${text.slice(0, width - 1)}…`;
}

function pad(text: string, width: number): string {
  return text.length >= width ? text : `${text}${' '.repeat(width - text.length)}`;
}

export interface TableOptions {
  /** Show permissive components too. Off by default: the table is the exceptions. */
  all?: boolean;
}

export function renderLicenseTable(report: LicenseReport, options: TableOptions = {}): string {
  const rows = report.components.filter(
    (component) => options.all === true || component.class !== 'permissive' || component.deprecated.length > 0,
  );
  const hidden = report.components.length - rows.length;

  const headers = ['CLASS', 'SCOPE', 'COMPONENT', 'NORMALIZED', 'ORIGINAL'] as const;
  const widths = [22, 7, 34, 44, 44];
  const cells = rows.map((component) => [
    clip(classLabel(component), widths[0] ?? 22),
    component.scope,
    clip(componentLabel(component), widths[2] ?? 34),
    clip(normalizedLabel(component), widths[3] ?? 44),
    clip(originalLabel(component), widths[4] ?? 44),
  ]);

  const lines: string[] = [];
  lines.push(headers.map((header, index) => pad(header, widths[index] ?? 0)).join('  ').trimEnd());
  for (const row of cells) lines.push(row.map((cell, index) => pad(cell, widths[index] ?? 0)).join('  ').trimEnd());
  if (rows.length === 0) lines.push('every component is permissively licensed');
  if (hidden > 0) {
    lines.push(
      `${count(hidden, 'permissive component')} not shown; \`--all\` lists every component, and \`--format md\` prints the full expressions.`,
    );
  }
  return lines.join('\n');
}

export function renderLicenseMarkdown(report: LicenseReport, decision?: RenderedDecision): string {
  const lines: string[] = [];
  lines.push(`# Licence report: ${escapeMarkdown(report.root.name)}@${escapeMarkdown(report.root.version)}`, '');
  lines.push(
    `${count(report.counts.components, 'component')} read from the SBOM/SCA inventory. ` +
      'A class is an obligation, not a verdict: the policy is what decides.',
  );
  lines.push('');

  lines.push('## Counts', '');
  lines.push('| Class | Runtime | Dev | Total |');
  lines.push('| --- | --- | --- | --- |');
  for (const licenseClass of LICENSE_CLASSES) {
    lines.push(
      `| ${licenseClass} | ${report.counts.byScope.runtime[licenseClass]} | ${report.counts.byScope.dev[licenseClass]} | ${report.counts.byClass[licenseClass]} |`,
    );
  }
  lines.push('');

  lines.push('## Components', '');
  lines.push('| Component | Scope | Class | Normalized | Original |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const component of report.components) {
    lines.push(
      `| ${escapeMarkdown(componentLabel(component))} | ${component.scope} | ${escapeMarkdown(classLabel(component))} | ` +
        `${escapeMarkdown(normalizedLabel(component))} | ${escapeMarkdown(originalLabel(component))} |`,
    );
  }
  lines.push('');

  if (report.findings.length > 0) {
    lines.push('## Findings', '');
    lines.push('| Kind | Severity | Scope | Component | Message |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const finding of report.findings) {
      lines.push(
        `| ${finding.kind} | ${finding.severity} | ${finding.scope} | ${escapeMarkdown(`${finding.component}@${finding.version}`)} | ${escapeMarkdown(finding.message)} |`,
      );
    }
    lines.push('');
  }

  if (report.unresolved.length > 0) {
    lines.push('## Not in this report', '');
    lines.push('These dependencies were named by the tree but could not be pinned, so no component exists for them.');
    lines.push('');
    for (const entry of report.unresolved) {
      lines.push(`- ${escapeMarkdown(`${entry.ecosystem} ${entry.name}${entry.version ? `@${entry.version}` : ''}`)} (${entry.source}): ${escapeMarkdown(entry.detail)}`);
    }
    lines.push('');
  }

  if (report.unreadable.length > 0) {
    lines.push('## Sources that could not be read', '');
    for (const entry of report.unreadable) lines.push(`- ${escapeMarkdown(entry.file)}: ${escapeMarkdown(entry.detail)}`);
    lines.push('');
    lines.push('Their components are absent, so this document is not evidence about them.');
    lines.push('');
  }

  if (decision) {
    lines.push('## Policy', '');
    lines.push(
      `Policy \`${escapeMarkdown(decision.policyPath ?? '(built-in)')}\`: **${decisionLabel(decision)}** (exit ${decision.exitCode}). ` +
        `${decision.counts.allow} allowed, ${decision.counts.review} review, ${decision.counts.deny} denied, ${decision.counts.notJudged} not judged.`,
    );
    lines.push('');
    const judged = decision.outcomes.filter((outcome) => outcome.action === 'deny' || outcome.action === 'review');
    if (judged.length > 0) {
      lines.push('| Action | Component | Scope | Class | Alternative | Reasons |');
      lines.push('| --- | --- | --- | --- | --- | --- |');
      for (const outcome of judged) {
        lines.push(
          `| ${outcome.action} | ${escapeMarkdown(`${outcome.component}@${outcome.version}`)} | ${outcome.scope} | ${outcome.class} | ` +
            `${escapeMarkdown(outcome.alternative ?? '-')} | ${escapeMarkdown(outcome.reasons.join('; '))} |`,
        );
      }
      lines.push('');
    }
    for (const error of decision.errors) lines.push(`- error: ${escapeMarkdown(error.detail)}`);
    for (const warning of decision.warnings) lines.push(`- warning: ${escapeMarkdown(warning)}`);
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push('## Notes', '');
    for (const warning of report.warnings) lines.push(`- ${escapeMarkdown(warning)}`);
    lines.push('');
  }

  lines.push('## What this document does not say', '');
  lines.push('It is not legal advice. A class is a reading of the licence text, and a policy outcome is a decision recorded against it.');
  lines.push('A component with no finding was not proven unencumbered; it was read as one of the classes above.');
  lines.push('');
  return lines.join('\n');
}

export function renderLicenseJson(report: LicenseReport, decision?: RenderedDecision): string {
  return JSON.stringify(decision ? { report, decision } : { report }, null, 2);
}
