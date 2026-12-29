/**
 * Suppression: what this run excluded, why, and what it refused to exclude.
 *
 * Three sources can exclude a finding, and each leaves a record on the finding
 * itself rather than removing it:
 *
 * - a **baseline** entry a person accepted, with a reason and a date;
 * - an **inline** comment at the finding, with a reason;
 * - a **VEX statement** that refutes it, which also changes the state, because a
 *   refuted claim is not an accepted one.
 *
 * Every refusal is recorded too. An expired entry, an entry with no reason, a
 * comment with no reason, a VEX statement about another product, a VEX statement
 * that contradicts a recorded path: each appears in the ledger, so a count that
 * shrank always has a sentence explaining where the findings went.
 *
 * The order is deliberate. A baseline is a person's decision about a finding
 * they have seen, so it wins. A VEX document is an assertion about a product, so
 * it applies only to findings whose state still rests on the scanner alone
 * (`present`, `unknown`); it never overturns executable proof or a recorded
 * path, and a statement that tries is reported as a conflict.
 */

import { matchBaseline, type Baseline, type BaselineMatch } from './baseline.js';
import { compareFindings } from './normalise.js';
import { inlinePlacementSuppressions } from './inlinePlacement.js';
import type { VexReading, VexStatement } from '../vex/consume.js';
import {
  FINDING_STATES,
  type ContractDocument,
  type ContractFinding,
  type FindingState,
  type IgnoredSuppression,
  type StateCounts,
  type SuppressionSource,
} from './types.js';

/** The states a VEX `not_affected` statement may overturn. */
const VEX_REFUTABLE: readonly FindingState[] = ['present', 'unknown'];

/** The states a VEX `not_affected` statement must not overturn, because they rest on stronger evidence. */
const VEX_PROVEN: readonly FindingState[] = ['exploitable', 'reachable'];

export interface VexInput {
  path: string;
  reading: VexReading;
}

export interface SuppressOptions {
  /** A baseline file, already parsed, and the path it came from. */
  baseline?: { baseline: Baseline; path: string } | null;
  /** Where to read source files for inline directives. Omitted skips the inline pass. */
  inline?: { target: string; read: (path: string) => string | null; enabled?: boolean } | null;
  /** VEX documents to apply. */
  vex?: VexInput[] | null;
  /** The product PURL statements must name to apply. Null applies only to statements that name none. */
  product?: string | null;
  now?: Date;
}

/** Identifiers a VEX statement may use for the vulnerability a finding reports. */
function vulnerabilityIdsOf(finding: ContractFinding): string[] {
  const ids = new Set<string>();
  const add = (value: string | null): void => {
    if (!value) return;
    const upper = value.trim().toUpperCase();
    if (upper) ids.add(upper);
    // Adapters report a CWE with its title (`CWE-798: Use of Hard-coded
    // Credentials`) and a CVE behind a scanner prefix (`trivy/CVE-2021-44228`),
    // so the bare identifier is what a VEX document will use.
    const cwe = /\bCWE-\d+/.exec(upper);
    if (cwe) ids.add(cwe[0]);
    const advisory = /\b(CVE-\d{4}-\d{4,}|GHSA-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})\b/.exec(upper);
    if (advisory) ids.add(advisory[1] as string);
    const tail = upper.split(/[/\\:]/).pop();
    if (tail) ids.add(tail);
  };
  add(finding.rule);
  add(finding.cwe);
  for (const text of [finding.title, finding.message]) {
    const upper = text.toUpperCase();
    for (const match of upper.matchAll(/\b(CVE-\d{4}-\d{4,}|GHSA-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})\b/g)) {
      ids.add(match[1] as string);
    }
    const cwe = /\bCWE-\d+/.exec(upper);
    if (cwe) ids.add(cwe[0]);
  }
  return [...ids];
}

function statementApplies(statement: VexStatement, ids: Set<string>): boolean {
  return statement.vulnerabilityIds.some((id) => ids.has(id.toUpperCase()));
}

function productApplies(statement: VexStatement, product: string | null): boolean {
  if (statement.products.length === 0) return true;
  if (!product) return false;
  return statement.products.some((entry) => entry === product);
}

/**
 * The instant the statement was asserted, when the document says. The audit date
 * of an exclusion is the date of the claim, not the date somebody re-ran a scan.
 */
function statementTimestamp(statement: VexStatement): string | null {
  if (!statement.timestamp) return null;
  const parsed = Date.parse(statement.timestamp);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}

/** The sentence recorded as the exclusion's reason, from the statement's own words. */
function reasonFor(statement: VexStatement): string {
  const why = statement.justification ? `justification: ${statement.justification}` : null;
  const said = statement.note ? `"${statement.note.trim()}"` : null;
  const detail = [why, said].filter(Boolean).join('; ');
  return detail.length > 0 ? `${statement.status}; ${detail}` : statement.status;
}

/** A `present` or `unknown` finding, rewritten as refuted, keeping its provenance. */
function refute(finding: ContractFinding, statement: VexStatement, recordedAt: string): ContractFinding {
  const base = {
    ...finding,
    state: 'not_applicable' as const,
    stateSupport: { kind: 'exclusion_rule' as const, ref: statement.source },
    path: null,
    judgement: {
      ...finding.judgement,
      verdict: 'not_applicable' as const,
      rule: 'exclusion_rule' as const,
      evidence: [...finding.judgement.evidence, { kind: 'exclusion_rule' as const, ref: statement.source }],
    },
    suppression: {
      kind: 'vex' as const,
      source: statement.source,
      reason: reasonFor(statement),
      acceptedBy: null,
      recordedAt,
      expires: null,
    },
  };
  return base as ContractFinding;
}

function stateCounts(findings: ContractFinding[]): StateCounts {
  const states = Object.fromEntries(FINDING_STATES.map((key) => [key, 0])) as StateCounts;
  for (const finding of findings) states[finding.state] += 1;
  return states;
}

/**
 * Applies every exclusion source to a document and returns a new document whose
 * findings carry what excluded them, plus the accounting a reader needs.
 *
 * The input document is not modified: a caller that wants the raw run keeps it.
 */
export function applySuppressions(document: ContractDocument, options: SuppressOptions = {}): ContractDocument {
  const now = options.now ?? new Date();
  const baselinePath = options.baseline ? options.baseline.path : null;
  const baselineOutcome =
    options.baseline && baselinePath
      ? matchBaseline(document, options.baseline.baseline, baselinePath, now)
      : null;
  const inlineOutcome = options.inline ? inlinePlacementSuppressions(document, options.inline) : null;

  const byFinding = new Map<string, ContractFinding>();
  for (const finding of document.findings) byFinding.set(finding.id, finding);

  const ignored: IgnoredSuppression[] = [];

  for (const refusal of baselineOutcome?.refused ?? []) {
    ignored.push({ kind: 'baseline', source: refusal.source, findingId: refusal.findingId, reason: refusal.reason });
  }
  for (const unmatched of baselineOutcome?.unmatched ?? []) {
    ignored.push({
      kind: 'baseline',
      source: unmatched,
      findingId: null,
      reason: 'no finding in this scan matches this entry, so it excludes nothing today',
    });
  }

  // A baseline is a person's decision, so it is applied first and wins over the
  // other two sources when both cover one finding.
  for (const match of baselineOutcome?.matched ?? ([] as BaselineMatch[])) {
    const finding = byFinding.get(match.finding.id);
    if (!finding || finding.suppression) continue;
    byFinding.set(finding.id, {
      ...finding,
      suppression: {
        kind: 'baseline',
        source: match.source,
        reason: match.entry.reason,
        acceptedBy: match.entry.acceptedBy,
        recordedAt: new Date(match.entry.acceptedAt as string).toISOString(),
        expires: match.entry.expires ? new Date(match.entry.expires).toISOString() : null,
      },
    });
  }

  for (const refusal of inlineOutcome?.refused ?? []) {
    ignored.push({ kind: 'inline', source: refusal.source, findingId: refusal.findingId, reason: refusal.reason });
  }
  for (const match of inlineOutcome?.matched ?? []) {
    const finding = byFinding.get(match.finding.id);
    if (!finding || finding.suppression) continue;
    byFinding.set(finding.id, { ...finding, suppression: match.suppression });
  }

  // A statement that excludes nothing is not an error, but a supplier's document
  // with three hundred statements must not put three hundred lines into every
  // scan's ledger: the count per document says the same thing once.
  const unmatchedBySource = new Map<string, number>();
  for (const vexDocument of options.vex ?? []) {
    for (const statement of vexDocument.reading.statements) {
      if (statement.status !== 'not_affected') {
        // `affected` agrees with an actionable finding and contradicts nothing;
        // `fixed` claims a remedy this run did not verify; `under_investigation`
        // is the absence of an answer. None of them excludes a finding.
        continue;
      }
      // Two different facts: the statement covers no finding at all, or it
      // covers one and was refused. Only the first belongs in the per-document
      // count below; a refusal has a sentence and a finding of its own.
      let reachesAnyFinding = false;
      for (const finding of [...byFinding.values()]) {
        const ids = new Set(vulnerabilityIdsOf(finding));
        if (!statementApplies(statement, ids)) continue;
        reachesAnyFinding = true;
        if (!productApplies(statement, options.product ?? null)) {
          ignored.push({
            kind: 'vex',
            source: statement.source,
            findingId: finding.id,
            reason: options.product
              ? `the statement names ${statement.products.join(', ')} and not ${options.product}`
              : 'the statement names a product and no --vex-product was given to match it against',
          });
          continue;
        }
        if (finding.suppression) {
          ignored.push({
            kind: 'vex',
            source: statement.source,
            findingId: finding.id,
            reason: `the finding is already excluded by ${finding.suppression.kind} ${finding.suppression.source}, so this statement changes nothing`,
          });
          continue;
        }
        if (!VEX_REFUTABLE.includes(finding.state)) {
          ignored.push({
            kind: 'vex',
            source: statement.source,
            findingId: finding.id,
            reason: VEX_PROVEN.includes(finding.state)
              ? `the statement says not affected, but this run recorded ${finding.state} (${finding.stateSupport.kind}: ${finding.stateSupport.ref}), and a recorded path or proof is stronger evidence`
              : `the statement says not affected, and this run already reaches the same conclusion: ${finding.state} (${finding.stateSupport.kind}: ${finding.stateSupport.ref})`,
          });
          continue;
        }
        byFinding.set(
          finding.id,
          refute(finding, statement, statementTimestamp(statement) ?? now.toISOString()),
        );
      }
      if (!reachesAnyFinding) unmatchedBySource.set(vexDocument.path, (unmatchedBySource.get(vexDocument.path) ?? 0) + 1);
    }
  }

  for (const vexDocument of options.vex ?? []) {
    const unmatched = unmatchedBySource.get(vexDocument.path) ?? 0;
    if (unmatched === 0) continue;
    const total = vexDocument.reading.statements.length;
    ignored.push({
      kind: 'vex',
      source: vexDocument.path,
      findingId: null,
      reason: `${unmatched} of ${total} ${
        total === 1 ? 'statement names a vulnerability' : 'statements name vulnerabilities'
      } no finding in this run reports, so they excluded nothing`,
    });
  }

  const findings = [...byFinding.values()].sort(compareFindings);
  const counts = { baseline: 0, inline: 0, vex: 0 };
  for (const finding of findings) {
    if (finding.suppression) counts[finding.suppression.kind] += 1;
  }

  const sources: SuppressionSource[] = [];
  if (options.baseline && baselinePath) {
    sources.push({ kind: 'baseline', path: baselinePath, rules: options.baseline.baseline.entries.length });
  }
  for (const vexDocument of options.vex ?? []) {
    sources.push({ kind: 'vex', path: vexDocument.path, rules: vexDocument.reading.statements.length });
  }

  return {
    ...document,
    states: stateCounts(findings),
    suppressions: {
      total: counts.baseline + counts.inline + counts.vex,
      baseline: counts.baseline,
      inline: counts.inline,
      vex: counts.vex,
      sources,
      ignored: ignored.sort((a, b) => (a.source < b.source ? -1 : a.source > b.source ? 1 : 0)),
    },
    findings,
  };
}

/** Findings that no source excluded: what a gate and a pipeline act on. */
export function actionable(document: ContractDocument): ContractFinding[] {
  return document.findings.filter((finding) => finding.suppression === null);
}
