/**
 * VEX in the aggregate: a statement refutes a finding, and the finding stays.
 *
 * The reader is `src/vex/consume.ts`, which already accepts OpenVEX, CycloneDX
 * VEX and Arniko's own attestation and refuses a CSAF advisory it cannot
 * resolve products for. This file decides what a read statement does to an
 * imported run, and it does the one thing the contract does: it never removes a
 * finding. A refuted finding keeps its place, gains a suppression record naming
 * the statement, the vulnerability, the product and the justification, and the
 * run's summary counts it as suppressed beside the total.
 *
 * Only `not_affected` excludes. `fixed` claims a remedy this run did not verify,
 * `under_investigation` is the absence of an answer, and `affected` agrees with
 * the finding: none of the three may make a finding disappear.
 */

import type { VexReading, VexStatement } from '../vex/consume.js';
import {
  summarise,
  type AggregateFinding,
  type AggregateRun,
  type AggregateSuppression,
} from './types.js';

/** One document to apply, already read. */
export interface VexInput {
  path: string;
  reading: VexReading;
}

/** One statement that reached a finding and did not exclude it, and why. */
export interface IgnoredVex {
  source: string;
  findingId: string | null;
  reason: string;
}

/** What one document did. */
export interface VexDocumentTally {
  path: string;
  format: string;
  statements: number;
  /** `not_affected` statements that named at least one finding. */
  matched: number;
  /** Findings this document newly suppressed. */
  suppressed: number;
  ignored: number;
}

export interface VexAccounting {
  documents: VexDocumentTally[];
  suppressed: number;
  /** Suppressed findings whose statement gave no justification and no note. */
  withoutJustification: number;
  ignored: IgnoredVex[];
}

export interface ApplyVexOptions {
  /** The PURL of the target, when a statement names one and the finding does not. */
  product?: string | null;
  now?: Date;
}

export interface ApplyVexResult {
  run: AggregateRun;
  accounting: VexAccounting;
}

/**
 * Every identifier a statement may use for the vulnerability a finding reports.
 *
 * A scanner writes a CVE behind its own prefix (`trivy/CVE-2021-44228`) and a
 * CWE with its title, so the bare identifiers are extracted as well as the
 * literal rule id.
 */
export function vulnerabilityIdsOf(finding: AggregateFinding): string[] {
  const ids = new Set<string>();
  const add = (value: string | null): void => {
    if (!value) return;
    const upper = value.trim().toUpperCase();
    if (!upper) return;
    ids.add(upper);
    const cwe = /\bCWE-\d+/.exec(upper);
    if (cwe) ids.add(cwe[0]);
    const advisory = /\b(CVE-\d{4}-\d{4,}|GHSA-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})\b/.exec(upper);
    if (advisory) ids.add(advisory[1] as string);
    const tail = upper.split(/[/\\:]/).pop();
    if (tail) ids.add(tail);
  };
  add(finding.ruleId);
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

function statementApplies(statement: VexStatement, ids: readonly string[]): boolean {
  return statement.vulnerabilityIds.some((id) => ids.includes(id.toUpperCase()));
}

/**
 * Whether the statement is about this product.
 *
 * A statement that names no product restricts nothing. One that names products
 * applies when the finding's package or the caller's product is among them;
 * otherwise it is refused with the names it did carry.
 */
function productApplies(statement: VexStatement, finding: AggregateFinding, product: string | null): boolean {
  if (statement.products.length === 0) return true;
  if (finding.package && statement.products.includes(finding.package)) return true;
  if (product && statement.products.includes(product)) return true;
  return false;
}

function recordedAt(statement: VexStatement, now: Date): string {
  if (!statement.timestamp) return now.toISOString();
  const parsed = Date.parse(statement.timestamp);
  return Number.isNaN(parsed) ? now.toISOString() : new Date(parsed).toISOString();
}

/** The matched vulnerability id, for the record: the statement's own first name. */
function matchedVulnerability(statement: VexStatement, ids: readonly string[]): string | null {
  return statement.vulnerabilityIds.find((id) => ids.includes(id.toUpperCase())) ?? null;
}

/**
 * Applies every document to a run and returns a new run.
 *
 * The input run is not modified: a caller that wants the unrefuted import keeps
 * it. The summary is recomputed from the resulting findings, so the invariant
 * `total = actionable + suppressed` holds by construction rather than by hand.
 */
export function applyVex(
  run: AggregateRun,
  documents: readonly VexInput[],
  options: ApplyVexOptions = {},
): ApplyVexResult {
  const now = options.now ?? new Date();
  const product = options.product ?? null;
  const findings = new Map<string, AggregateFinding>(run.findings.map((finding) => [finding.id, finding]));
  const ignored: IgnoredVex[] = [];
  const tallies: VexDocumentTally[] = [];

  for (const document of documents) {
    const tally: VexDocumentTally = {
      path: document.path,
      format: document.reading.format,
      statements: document.reading.statements.length,
      matched: 0,
      suppressed: 0,
      ignored: 0,
    };
    const unmatched: string[] = [];

    for (const statement of document.reading.statements) {
      if (statement.status !== 'not_affected') {
        // `affected` agrees with an actionable finding, `fixed` claims a remedy
        // this run did not verify, and `under_investigation` is no answer. None
        // of them excludes a finding.
        continue;
      }
      let reachesAnyFinding = false;
      for (const finding of [...findings.values()]) {
        const ids = vulnerabilityIdsOf(finding);
        if (!statementApplies(statement, ids)) continue;
        reachesAnyFinding = true;
        if (!productApplies(statement, finding, product)) {
          tally.ignored += 1;
          ignored.push({
            source: statement.source,
            findingId: finding.id,
            reason: product
              ? `the statement names ${statement.products.join(', ')} and neither ${product} nor the finding's package`
              : "the statement names a product, the finding names none, and no --vex-product was given to match it against",
          });
          continue;
        }
        if (finding.suppressed) {
          const already = finding.suppressions.map((entry) => `${entry.kind} ${entry.source}`).join(', ');
          tally.ignored += 1;
          ignored.push({
            source: statement.source,
            findingId: finding.id,
            reason: `the finding is already excluded (${already}), so this statement changes nothing`,
          });
          continue;
        }
        const suppression: AggregateSuppression = {
          kind: 'vex',
          source: statement.source,
          status: statement.status,
          justification: statement.justification ?? statement.note,
          vulnerabilityId: matchedVulnerability(statement, ids),
          product: statement.products[0] ?? null,
          recordedAt: recordedAt(statement, now),
        };
        findings.set(finding.id, {
          ...finding,
          suppressions: [...finding.suppressions, suppression],
          suppressed: true,
        });
        tally.suppressed += 1;
      }
      if (reachesAnyFinding) tally.matched += 1;
      else unmatched.push(statement.source);
    }

    if (unmatched.length > 0) {
      ignored.push({
        source: document.path,
        findingId: null,
        reason: `${unmatched.length} of ${tally.statements} not_affected statement(s) name vulnerabilities no finding in this run reports, so they excluded nothing`,
      });
    }
    tallies.push(tally);
  }

  const next: AggregateFinding[] = [...findings.values()];
  const suppressed = next.filter((finding) => finding.suppressed);
  const updated: AggregateRun = { ...run, findings: next, summary: summarise(next) };

  return {
    run: updated,
    accounting: {
      documents: tallies,
      suppressed: suppressed.length,
      withoutJustification: suppressed.filter(
        (finding) => !finding.suppressions.some((entry) => entry.kind === 'vex' && entry.justification),
      ).length,
      ignored: ignored.sort((left, right) =>
        left.source < right.source ? -1 : left.source > right.source ? 1 : 0,
      ),
    },
  };
}
