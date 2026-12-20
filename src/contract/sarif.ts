/**
 * SARIF 2.1.0, projected from the contract.
 *
 * The projection is one-way and lossy by design: code scanning needs a
 * location, a rule, the controls the rule satisfies and the state as a
 * property. Losing detail is acceptable; gaining an unverified field is not, so
 * nothing here is computed from the raw scanner output — only from the contract
 * document.
 *
 * State is a property (`arniko/state`) rather than a level, because SARIF's
 * levels are an alarm and Arniko does not publish alarms: `critical` and
 * `high` map to `error` for triage, and the state says what is actually known.
 */

import { mapFinding } from '../compliance/control-mappings.js';
import type { Framework } from '../compliance/control-mappings.js';
import type { ContractDocument, ContractFinding, FindingFix, Severity } from './types.js';

// ─── SARIF 2.1.0 shapes, as far as Arniko projects into them ────────────────

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription?: { text: string };
  defaultConfiguration?: { level: 'error' | 'warning' | 'note' | 'none' };
  helpUri?: string;
  properties?: { tags: string[]; compliance?: Partial<Record<Framework, string[]>> };
}

export interface SarifFix {
  description: { text: string };
  /** Required by SARIF 2.1.0. Arniko emits a zero-width no-op edit: suggestions are data and no patch is executed. */
  artifactChanges: Array<{
    artifactLocation: { uri: string };
    replacements: Array<{
      deletedRegion: { startLine: number; startColumn?: number; endLine?: number; endColumn?: number };
      insertedContent?: { text: string };
      properties?: Record<string, unknown>;
    }>;
    properties?: Record<string, unknown>;
  }>;
  properties?: { 'arniko/fix': FindingFix; [key: string]: unknown };
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note' | 'none';
  message: { text: string };
  locations?: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region?: { startLine: number; startColumn?: number };
    };
  }>;
  fingerprints?: Record<string, string>;
  suppressions?: Array<{ kind: string; justification?: string }>;
  /** Data-only fix suggestions, with the structured fix preserved on `properties`. */
  fixes?: SarifFix[];
  properties?: Record<string, unknown>;
}

/**
 * What happened when the tool ran. A SARIF consumer reads `executionSuccessful`
 * to decide whether an empty `results` list means "checked, nothing found" or
 * "nothing ran", so every run carries one.
 */
export interface SarifInvocation {
  executionSuccessful: boolean;
  toolExecutionNotifications?: Array<{
    level: 'error' | 'warning' | 'note';
    message: { text: string };
  }>;
}

export interface SarifRun {
  tool: {
    driver: { name: string; version: string; informationUri: string; rules: SarifRule[] };
  };
  results: SarifResult[];
  invocations?: SarifInvocation[];
  properties?: { scanId: string; durationMs?: number; [key: string]: unknown };
}

export interface SarifDocument {
  version: '2.1.0';
  $schema: string;
  runs: SarifRun[];
}

export interface SarifProjectionOptions {
  driverName?: string;
  toolVersion?: string;
  /**
   * Whether a policy exclusion may reach code scanning as a suppression.
   *
   * `policy-exclusions` (the default) writes one only for a `not_applicable`
   * finding, whose `stateSupport.ref` names the exclusion rule that produced it,
   * and names that rule in the justification. `none` writes no suppression at
   * all.
   *
   * No other state is ever a suppression. `unreachable` and `unknown` are
   * statements about the analysis, not decisions to ignore a finding; writing
   * one as a suppression closes the alert, which is how a scan that stopped
   * looking comes to resemble a fix. The state travels in the `arniko/state`
   * property instead, where a reviewer can see it and a filter can act on it.
   */
  suppressions?: 'policy-exclusions' | 'none';
  /**
   * Extra properties for one result. A comparison uses it to carry what changed
   * (`arniko/change`), which belongs in SARIF rather than in a comment alone.
   */
  extraProperties?: (finding: ContractFinding) => Record<string, unknown> | null;
}

const LEVELS: Record<Severity, 'error' | 'warning' | 'note' | 'none'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

/** The rule a finding belongs to: its CWE, else the scanner's own rule id. */
export function sarifRuleId(finding: ContractFinding): string {
  return finding.cwe ?? finding.rule ?? `${finding.scanner}-${finding.id}`;
}

/** Control references, or undefined when this finding maps to nothing. */
export function complianceFor(finding: ContractFinding): Partial<Record<Framework, string[]>> | undefined {
  const compliance: Partial<Record<Framework, string[]>> = {};
  for (const mapped of mapFinding({
    cwe: finding.cwe ?? undefined,
    category: finding.category ?? undefined,
    tool: finding.scanner,
  })) {
    compliance[mapped.framework] = [...mapped.controls];
  }
  return Object.keys(compliance).length > 0 ? compliance : undefined;
}

function ruleFor(id: string, findings: ContractFinding[]): SarifRule {
  const finding = findings[0] as ContractFinding;
  const rule: SarifRule = {
    id,
    name: finding.title.replace(/[^a-zA-Z0-9]/g, ''),
    shortDescription: { text: finding.title },
    fullDescription: { text: finding.message },
    defaultConfiguration: { level: LEVELS[finding.severity] },
    properties: {
      tags: [finding.owasp, 'arniko', finding.scanner].filter((tag): tag is string => Boolean(tag)),
    },
  };

  // One rule id can be shared by findings that map to different controls, so a
  // rule only carries the mapping when every finding under it agrees.
  const mappings = new Set(findings.map((entry) => JSON.stringify(complianceFor(entry) ?? null)));
  if (mappings.size === 1) {
    const compliance = complianceFor(finding);
    if (compliance) rule.properties = { ...rule.properties, tags: rule.properties?.tags ?? [], compliance };
  }

  const cweNumber = finding.cwe ? /\d+/.exec(finding.cwe)?.[0] : undefined;
  if (cweNumber) rule.helpUri = `https://cwe.mitre.org/data/definitions/${cweNumber}.html`;
  return rule;
}

/**
 * The text a SARIF fingerprint is derived from.
 *
 * `arniko/v1` hashed `title + description`; the contract's `message` is
 * `title: description`, so the description is recovered here rather than
 * rebuilding a different string and resetting every alert identity a code
 * scanning upload already deduped.
 */
function fingerprintText(finding: ContractFinding): string {
  const prefix = `${finding.title}: `;
  const description = finding.message.startsWith(prefix)
    ? finding.message.slice(prefix.length)
    : finding.message;
  return finding.title + description;
}

function suppressionFor(
  finding: ContractFinding,
  mode: NonNullable<SarifProjectionOptions['suppressions']>,
): SarifResult['suppressions'] {
  if (mode === 'none') return undefined;
  // An exclusion somebody recorded is a suppression with its own audit trail: a
  // code-scanning upload that drops a baseline entry re-opens a finding a person
  // already accepted, and one that drops a VEX refutation reports a vulnerability
  // the product is not affected by.
  if (finding.suppression) {
    const record = finding.suppression;
    return [
      {
        kind: record.kind === 'inline' ? 'inSource' : 'external',
        justification: `${record.source} on ${record.recordedAt}: ${record.reason}`,
      },
    ];
  }
  // A suppression is a policy decision. Only an exclusion rule makes one.
  if (finding.state !== 'not_applicable') return undefined;
  if (finding.stateSupport.kind !== 'exclusion_rule') return undefined;
  return [{ kind: 'external', justification: `excluded by ${finding.stateSupport.ref}` }];
}

function resultFor(
  finding: ContractFinding,
  mode: NonNullable<SarifProjectionOptions['suppressions']>,
  extraProperties?: SarifProjectionOptions['extraProperties'],
): SarifResult {
  const ruleId = sarifRuleId(finding);
  const result: SarifResult = {
    ruleId,
    level: LEVELS[finding.severity],
    message: { text: finding.message },
    fingerprints: {
      'arniko/v1': Buffer.from(fingerprintText(finding), 'utf8').toString('base64'),
      'arniko/finding/2': finding.id,
    },
    properties: {
      'arniko/state': finding.state,
      'arniko/severity': finding.severity,
      'arniko/confidence': finding.judgement.confidence,
      'arniko/rule': finding.judgement.rule,
      'arniko/provenance': {
        verdict: finding.judgement.verdict,
        judges: finding.judgement.judges.map((judge) => ({
          id: judge.id,
          kind: judge.kind,
          version: judge.version,
          promptHash: judge.promptHash,
          responseHash: judge.responseHash,
          verdict: judge.verdict,
          discarded: judge.discarded,
        })),
      },
    },
  };

  const compliance = complianceFor(finding);
  if (compliance) {
    result.properties = { ...result.properties, compliance };
  }
  if (finding.remediation) {
    result.properties = { ...result.properties, 'arniko/remediation': finding.remediation };
  }
  // A customer's legal review reads the SARIF in their own tooling, so the rule
  // source travels here too rather than only in Arniko's own document. When
  // more than one pack claimed the finding, every one is listed: the record a
  // reader gates on names all of them, not the one that happened to sort first.
  if (finding.ruleSource) {
    result.properties = { ...result.properties, 'arniko/rule-source': finding.ruleSource };
  }
  if (finding.ruleSources && finding.ruleSources.length > 1) {
    // The locator travels with the id because two operator rule directories
    // record the same id, and a list of two identical ids names neither.
    result.properties = {
      ...result.properties,
      'arniko/rule-sources': finding.ruleSources.map((source) => ({ id: source.id, ref: source.ref })),
    };
  }

  if (finding.fixes && finding.fixes.length > 0) {
    const uri = finding.location?.file ?? 'dependency-manifest';
    result.fixes = finding.fixes.map((fix) => ({
      description: { text: fix.remediation },
      artifactChanges: [
        {
          artifactLocation: { uri },
          replacements: [
            {
              deletedRegion: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 },
              insertedContent: { text: '' },
              properties: { 'arniko/data-only': true },
            },
          ],
          properties: { 'arniko/data-only': true },
        },
      ],
      properties: { 'arniko/fix': fix },
    }));
  }

  const suppressions = suppressionFor(finding, mode);
  if (suppressions) result.suppressions = suppressions;

  const extra = extraProperties?.(finding);
  if (extra) result.properties = { ...result.properties, ...extra };

  if (finding.location) {
    result.locations = [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.location.file },
          region: {
            startLine: finding.location.line ?? 1,
            ...(finding.location.column ? { startColumn: finding.location.column } : {}),
          },
        },
      },
    ];
  }

  return result;
}

/** One run per contract document: one document is one scan. */
/**
 * Whether the run finished, and why not, in the field SARIF readers check.
 *
 * A run can complete and still have left work undone, and an upload from that
 * run closes the alerts of every scanner that did not run. Each one is named in
 * a notification so the gap travels with the results instead of living only in a
 * comment.
 */
function invocationFor(document: ContractDocument): SarifInvocation {
  const notifications: NonNullable<SarifInvocation['toolExecutionNotifications']> = [];
  if (document.scan.status !== 'completed') {
    notifications.push({
      level: 'error',
      message: { text: document.scan.error ?? 'the scan did not run to completion' },
    });
  }
  for (const scanner of document.scanners) {
    if (scanner.status === 'completed') continue;
    const cause = scanner.status === 'skipped' ? scanner.skipReason : scanner.failureKind;
    notifications.push({
      level: 'warning',
      message: {
        text: `${scanner.id} ${scanner.status}${
          cause ? ` (${cause.replace(/_/g, ' ')})` : ''
        }: ${scanner.reason ?? 'no reason recorded'}`,
      },
    });
  }
  return notifications.length > 0
    ? { executionSuccessful: document.scan.status === 'completed', toolExecutionNotifications: notifications }
    : { executionSuccessful: true };
}

export function sarifRun(document: ContractDocument, options: SarifProjectionOptions = {}): SarifRun {
  const suppressionMode = options.suppressions ?? 'policy-exclusions';
  const byRule = new Map<string, ContractFinding[]>();
  for (const finding of document.findings) {
    const id = sarifRuleId(finding);
    const bucket = byRule.get(id);
    if (bucket) bucket.push(finding);
    else byRule.set(id, [finding]);
  }

  const rules = [...byRule.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([id, findings]) => ruleFor(id, findings));

  return {
    tool: {
      driver: {
        name: options.driverName ?? 'arniko',
        version: options.toolVersion ?? document.engine.version,
        informationUri: 'https://github.com/Dirgha-AI/arniko',
        rules,
      },
    },
    results: document.findings.map((finding) => resultFor(finding, suppressionMode, options.extraProperties)),
    invocations: [invocationFor(document)],
    properties: {
      scanId: document.scan.id,
      durationMs: document.scan.durationMs ?? undefined,
      contract: document.schema,
      coverage: {
        requested: document.coverage.requested,
        completed: document.coverage.completed,
        skipped: document.coverage.skippedScanners,
        failed: document.coverage.failedScanners,
      },
      judges: document.engine.judges,
    },
  };
}

export function sarifFromContract(
  document: ContractDocument,
  options: SarifProjectionOptions = {},
): SarifDocument {
  return {
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [sarifRun(document, options)],
  };
}

/**
 * Recover the structured fix data from one SARIF result.
 *
 * The roundtrip is deliberate: a consumer that reads the SARIF `fixes` array
 * gets back the same `fixedVersion`, `firstPatched` and `upgradePath` the
 * contract carried, without executing the suggestion.
 */
export function fixesFromSarifResult(result: SarifResult): FindingFix[] {
  const fixes: FindingFix[] = [];
  for (const fix of result.fixes ?? []) {
    const structured = fix.properties?.['arniko/fix'];
    if (structured && typeof structured === 'object') fixes.push(structured);
  }
  return fixes;
}

/** Recover fixes from a SARIF document, keyed by the contract finding id fingerprint. */
export function fixesFromSarif(document: SarifDocument): Map<string, FindingFix[]> {
  const byFinding = new Map<string, FindingFix[]>();
  for (const run of document.runs) {
    for (const result of run.results) {
      const id = result.fingerprints?.['arniko/finding/2'];
      if (!id) continue;
      const fixes = fixesFromSarifResult(result);
      if (fixes.length > 0) byFinding.set(id, fixes);
    }
  }
  return byFinding;
}
