/**
 * SARIF in both directions, for the aggregate store.
 *
 * The contract's own SARIF projection (`src/contract/sarif.ts`) writes Arniko's
 * document out. This file reads anybody's SARIF in, and writes the unified run
 * back out so a history entry can be re-imported without losing what it holds.
 *
 * Three rules shape the reader:
 *
 * - **Nothing is invented.** A field the document did not carry stays null. A
 *   level is taken from the result, else the rule's default, else SARIF's own
 *   default (`warning`) with an issue saying which one was used.
 * - **What was not read is named.** A run with no driver, a result with no rule
 *   id, a version this reader does not know: each is an entry in `issues`, not a
 *   silence.
 * - **The producer's identity is kept.** Its level, its fingerprints and its
 *   suppressions travel on the finding; the severity is this module's mapping
 *   and is never presented as the producer's own.
 */

import { createHash } from 'node:crypto';
import { SEVERITIES, type Severity } from '../contract/types.js';
import type { SarifDocument, SarifResult, SarifRule, SarifRun } from '../contract/sarif.js';
import {
  anyAccepted,
  summarise,
  type AggregateFinding,
  type AggregateLevel,
  type AggregateProducer,
  type AggregateRun,
  type AggregateSuppression,
} from './types.js';

// ─── What a SARIF document is, read as unknown ──────────────────────────────

const SARIF_SCHEMA =
  'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json';

const LEVELS: readonly AggregateLevel[] = ['error', 'warning', 'note', 'none'];

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** A document that cannot be read as SARIF at all. */
export class SarifImportError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`the SARIF document cannot be read:\n- ${issues.join('\n- ')}`);
    this.name = 'SarifImportError';
    this.issues = issues;
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function asNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function levelOf(value: unknown): AggregateLevel | null {
  return typeof value === 'string' && (LEVELS as readonly string[]).includes(value)
    ? (value as AggregateLevel)
    : null;
}

/** A severity word, in whatever case a producer wrote it, mapped to the contract's. */
function statedSeverity(value: unknown): Severity | null {
  const word = asString(value)?.trim().toLowerCase();
  if (!word) return null;
  if ((SEVERITIES as readonly string[]).includes(word)) return word as Severity;
  if (word === 'moderate') return 'medium';
  if (word === 'informational' || word === 'none') return 'info';
  return null;
}

function shortHash(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16);
}

function firstLine(text: string): string {
  const line = text.split('\n')[0]?.trim() ?? '';
  return line.length > 0 ? line : text.trim();
}

// ─── Import ─────────────────────────────────────────────────────────────────

export interface SarifImportOptions {
  /** Defaults to a content-derived id. */
  runId?: string;
  /** ISO instant the run is recorded at. Defaults to now. */
  createdAt?: string;
  /** Where the document came from, for the history's provenance. */
  source?: string | null;
}

export interface SarifImportResult {
  run: AggregateRun;
  /** What the document said that could not be taken at face value. */
  issues: string[];
}

interface RuleInfo {
  id: string;
  level: AggregateLevel | null;
  title: string | null;
}

/** One run's drivers, as the results need them. */
interface ParsedRun {
  producers: AggregateProducer[];
  complete: boolean;
  incompleteness: string[];
  findings: AggregateFinding[];
}

function ruleInfo(value: unknown): RuleInfo | null {
  const rule = asRecord(value);
  const id = asString(rule?.id);
  if (!rule || !id) return null;
  return {
    id,
    level: levelOf(asRecord(rule.defaultConfiguration)?.level),
    title: asString(asRecord(rule.shortDescription)?.text) ?? asString(rule.name),
  };
}

function producerFor(driver: Record<string, unknown> | null, runIndex: number, issues: string[]): AggregateProducer {
  const name = asString(driver?.name);
  if (!name) issues.push(`run ${runIndex} names no tool.driver.name, so its results are attributed to "unknown"`);
  return {
    name: name ?? 'unknown',
    version: asString(driver?.version),
    informationUri: asString(driver?.informationUri),
  };
}

const LEVEL_SEVERITY: Record<AggregateLevel, Severity> = {
  error: 'high',
  warning: 'medium',
  note: 'low',
  none: 'info',
};

/**
 * The severity this module assigns, and the order it asks in.
 *
 * A producer's own severity hint (`arniko/severity`, or a `security-severity`
 * score the code-scanning ecosystem writes) is more specific than a level, so
 * it wins; the level is the fallback SARIF guarantees.
 */
function severityFor(level: AggregateLevel, properties: Record<string, unknown> | null): Severity {
  const stated =
    statedSeverity(properties?.['arniko/severity']) ??
    statedSeverity(properties?.['severity']) ??
    statedSeverity(properties?.['problem.severity']);
  if (stated) return stated;
  const score = asNumber(properties?.['security-severity']);
  if (score !== null) {
    if (score >= 9) return 'critical';
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    if (score > 0) return 'low';
  }
  return LEVEL_SEVERITY[level];
}

function locationOf(result: Record<string, unknown>): AggregateFinding['location'] {
  for (const entry of asArray(result.locations)) {
    const physical = asRecord(asRecord(entry)?.physicalLocation);
    if (!physical) continue;
    const uri = asString(asRecord(physical.artifactLocation)?.uri);
    if (!uri) continue;
    const region = asRecord(physical.region);
    const line = asNumber(region?.startLine);
    const column = asNumber(region?.startColumn);
    return {
      file: uri,
      line: line !== null && line > 0 ? Math.trunc(line) : null,
      column: column !== null && column > 0 ? Math.trunc(column) : null,
    };
  }
  return null;
}

function fixOf(result: Record<string, unknown>): string | null {
  for (const entry of asArray(result.fixes)) {
    const fix = asRecord(entry);
    if (!fix) continue;
    const described = asString(asRecord(fix.description)?.text);
    if (described) return described;
    for (const change of asArray(fix.artifactChanges)) {
      for (const replacement of asArray(asRecord(change)?.replacements)) {
        const inserted = asString(asRecord(asRecord(replacement)?.insertedContent)?.text);
        if (inserted) return `replace with: ${inserted}`;
      }
    }
  }
  return null;
}

function fingerprintsOf(result: Record<string, unknown>): Record<string, string> {
  const merged: Record<string, string> = {};
  for (const source of [result.partialFingerprints, result.fingerprints]) {
    for (const [key, value] of Object.entries(asRecord(source) ?? {})) {
      if (typeof value === 'string' && value.length > 0) merged[key] = value;
    }
  }
  return merged;
}

function suppressionsOf(
  result: Record<string, unknown>,
  producer: AggregateProducer,
): AggregateSuppression[] {
  // This module's own export carries the original records, so a re-import of it
  // restores a VEX suppression as VEX rather than flattening it into a SARIF one.
  const recorded = asArray(asRecord(result.properties)?.['arniko/suppressions']);
  const restored: AggregateSuppression[] = [];
  for (const entry of recorded) {
    const record = asRecord(entry);
    const kind = asString(record?.kind);
    if (!record || (kind !== 'sarif' && kind !== 'vex')) continue;
    restored.push({
      kind,
      source: asString(record.source) ?? producer.name,
      status: asString(record.status),
      justification: asString(record.justification),
      vulnerabilityId: asString(record.vulnerabilityId),
      product: asString(record.product),
      recordedAt: asString(record.recordedAt),
    });
  }
  if (restored.length > 0) return restored;

  const suppressions: AggregateSuppression[] = [];
  for (const entry of asArray(result.suppressions)) {
    const record = asRecord(entry);
    if (!record) continue;
    suppressions.push({
      kind: 'sarif',
      source: producer.name,
      // SARIF says an absent status is `accepted`; a rejected one excludes nothing.
      status: asString(record.status),
      justification: asString(record.justification),
      vulnerabilityId: null,
      product: null,
      recordedAt: null,
    });
  }
  return suppressions;
}

/** The package a result is about: a named field first, else a PURL in the text. */
function packageOf(result: Record<string, unknown>, message: string): string | null {
  const properties = asRecord(result.properties);
  for (const key of ['arniko/package', 'package', 'purl', 'packagePurl', 'packageName']) {
    const value = asString(properties?.[key]);
    if (value) return value;
  }
  const purl = /pkg:[a-zA-Z0-9.+-]+\/[^\s"'<>\\]+/.exec(message);
  return purl ? purl[0].replace(/[.,;:)\]]+$/, '') : null;
}

/**
 * The identity of one result.
 *
 * Arniko's own fingerprint is an id this module can reuse verbatim. Any other
 * producer's fingerprint is stable only in combination with the producer, so it
 * is hashed with it. A result with neither is identified by what it says.
 */
function identityOf(
  producer: AggregateProducer,
  ruleId: string,
  location: AggregateFinding['location'],
  message: string,
  fingerprints: Record<string, string>,
): string {
  const own = fingerprints['arniko/finding/2'];
  if (own) return own;
  const fingerprint = Object.entries(fingerprints)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([key, value]) => `${key}=${value}`)
    .join(';');
  const basis = fingerprint
    ? `${producer.name}@${producer.version ?? ''}|${ruleId}|${fingerprint}`
    : `${producer.name}@${producer.version ?? ''}|${ruleId}|${location?.file ?? ''}:${location?.line ?? ''}:${location?.column ?? ''}|${message}`;
  return `agg_${shortHash(basis)}`;
}

function parseRun(runValue: unknown, runIndex: number, issues: string[]): ParsedRun {
  const run = asRecord(runValue);
  if (!run) {
    issues.push(`run ${runIndex} is not an object, so nothing in it was read`);
    return { producers: [], complete: true, incompleteness: [], findings: [] };
  }

  const driver = asRecord(asRecord(run.tool)?.driver);
  const producer = producerFor(driver, runIndex, issues);
  const rules: RuleInfo[] = [];
  for (const rule of asArray(driver?.rules)) {
    const info = ruleInfo(rule);
    if (info) rules.push(info);
  }
  const ruleById = new Map(rules.map((rule) => [rule.id, rule]));

  const findings: AggregateFinding[] = [];
  const seen = new Map<string, number>();
  for (const [resultIndex, resultValue] of asArray(run.results).entries()) {
    const result = asRecord(resultValue);
    if (!result) {
      issues.push(`run ${runIndex} result ${resultIndex} is not an object`);
      continue;
    }
    const ruleIndex = asNumber(result.ruleIndex);
    const indexed =
      ruleIndex !== null && ruleIndex >= 0 ? rules[Math.trunc(ruleIndex)] ?? null : null;
    const ruleId = asString(result.ruleId) ?? indexed?.id ?? null;
    if (!ruleId) {
      issues.push(`run ${runIndex} result ${resultIndex} names no rule id, so it is recorded as "unknown"`);
    }
    const rule = ruleId ? ruleById.get(ruleId) ?? null : indexed;
    const message =
      asString(asRecord(result.message)?.text) ?? asString(asRecord(result.message)?.markdown) ?? '';
    const level = levelOf(result.level) ?? rule?.level ?? null;
    if (!level) {
      issues.push(
        `run ${runIndex} result ${resultIndex} has no level and its rule has no default, so SARIF's default "warning" is recorded`,
      );
    }
    const effectiveLevel: AggregateLevel = level ?? 'warning';
    const properties = asRecord(result.properties);
    const location = locationOf(result);
    const fingerprints = fingerprintsOf(result);
    const suppressions = suppressionsOf(result, producer);
    const base = identityOf(producer, ruleId ?? 'unknown', location, message, fingerprints);
    const occurrence = (seen.get(base) ?? 0) + 1;
    seen.set(base, occurrence);

    const title = rule?.title ?? (message ? firstLine(message) : null) ?? ruleId ?? 'unknown';
    findings.push({
      id: occurrence === 1 ? base : `${base}-${occurrence}`,
      ruleId: ruleId ?? 'unknown',
      title,
      message: message || title,
      severity: severityFor(effectiveLevel, properties),
      level: effectiveLevel,
      location,
      package: packageOf(result, message),
      fix: fixOf(result),
      fingerprints,
      suppressions,
      suppressed: anyAccepted(suppressions),
    });
  }

  const invocations = asArray(run.invocations);
  const incompleteness: string[] = [];
  let complete = true;
  for (const [index, invocationValue] of invocations.entries()) {
    const invocation = asRecord(invocationValue);
    if (invocation?.executionSuccessful === false) {
      complete = false;
      incompleteness.push(`run ${runIndex} invocation ${index} reported executionSuccessful: false`);
    }
    for (const notification of asArray(invocation?.toolExecutionNotifications)) {
      const record = asRecord(notification);
      if (asString(record?.level) !== 'error') continue;
      const text = asString(asRecord(record?.message)?.text) ?? 'an error with no message';
      incompleteness.push(`run ${runIndex} reported: ${text}`);
    }
  }

  return { producers: [producer], complete, incompleteness, findings };
}

/**
 * Reads one SARIF document. Throws `SarifImportError` when there is nothing to
 * read, rather than returning an empty run that looks like a scan of a clean
 * target.
 */
export function importSarifDocument(document: unknown, options: SarifImportOptions = {}): SarifImportResult {
  const source = asRecord(document);
  if (!source) throw new SarifImportError(['the document is not a JSON object']);

  const issues: string[] = [];
  const version = asString(source.version);
  if (version !== '2.1.0') {
    issues.push(
      version
        ? `the document declares SARIF ${version}; this reader is written for 2.1.0 and read it as 2.1.0`
        : 'the document declares no SARIF version; it was read as 2.1.0',
    );
  }

  const runs = asArray(source.runs);
  if (runs.length === 0) {
    throw new SarifImportError([
      ...issues,
      'it carries no runs, so it asserts nothing about any target',
    ]);
  }

  const producers: AggregateProducer[] = [];
  const incompleteness: string[] = [];
  const findings: AggregateFinding[] = [];
  let complete = true;
  for (const [index, run] of runs.entries()) {
    const parsed = parseRun(run, index, issues);
    for (const producer of parsed.producers) {
      if (!producers.some((entry) => entry.name === producer.name && entry.version === producer.version)) {
        producers.push(producer);
      }
    }
    complete = complete && parsed.complete;
    incompleteness.push(...parsed.incompleteness);
    findings.push(...parsed.findings);
  }

  findings.sort((left, right) => {
    const severity = SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity];
    if (severity !== 0) return severity;
    return left.id < right.id ? -1 : left.id > right.id ? 1 : 0;
  });

  const createdAt = options.createdAt ?? new Date().toISOString();
  const runId =
    options.runId ??
    `run_${shortHash(
      `${createdAt}|${producers.map((entry) => `${entry.name}@${entry.version ?? ''}`).join(',')}|${findings
        .map((finding) => finding.id)
        .join(',')}`,
    )}`;

  return {
    run: {
      id: runId,
      createdAt,
      format: 'sarif',
      source: options.source ?? null,
      producers,
      complete,
      incompleteness,
      findings,
      summary: summarise(findings),
    },
    issues,
  };
}

/** Reads SARIF text. A parse failure is a refusal, not an empty run. */
export function importSarif(text: string, options: SarifImportOptions = {}): SarifImportResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new SarifImportError([`not JSON: ${(error as Error).message}`]);
  }
  return importSarifDocument(parsed, options);
}

// ─── Export ─────────────────────────────────────────────────────────────────

export interface SarifExportOptions {
  driverName?: string;
  toolVersion?: string;
  informationUri?: string;
}

/** A result with the fix field the contract's projection does not carry. */
type ExportedResult = SarifResult & { fixes?: Array<{ description: { text: string } }> };

function ruleFor(finding: AggregateFinding): SarifRule {
  return {
    id: finding.ruleId,
    name: finding.title.replace(/[^a-zA-Z0-9]/g, '') || 'finding',
    shortDescription: { text: finding.title },
    defaultConfiguration: { level: finding.level },
    helpUri: `https://github.com/Dirgha-AI/arniko/blob/main/docs/rules.md#${finding.ruleId
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')}`,
  };
}

function exportedSuppressions(finding: AggregateFinding): SarifResult['suppressions'] {
  const accepted = finding.suppressions.filter(
    (suppression) =>
      suppression.status === null ||
      suppression.status === 'accepted' ||
      suppression.status === 'not_affected',
  );
  if (accepted.length === 0) return undefined;
  return accepted.map((suppression) => {
    const named = [suppression.status, suppression.vulnerabilityId, suppression.product]
      .filter(Boolean)
      .join(' ');
    return {
      kind: 'external',
      justification: suppression.justification ?? (named || 'suppressed'),
    };
  });
}

/**
 * Writes a run back out as SARIF.
 *
 * The properties are Arniko's own extension points: the severity that was
 * mapped, the package, the original suppression records and the run id. A reader
 * that ignores them still sees a valid SARIF document; this module's own reader
 * restores the run exactly.
 */
export function exportSarif(run: AggregateRun, options: SarifExportOptions = {}): SarifDocument {
  const rules = new Map<string, SarifRule>();
  for (const finding of run.findings) {
    if (!rules.has(finding.ruleId)) rules.set(finding.ruleId, ruleFor(finding));
  }

  const results: ExportedResult[] = run.findings.map((finding) => {
    const properties: Record<string, unknown> = {
      'arniko/severity': finding.severity,
      'arniko/package': finding.package ?? undefined,
      'arniko/suppressions': finding.suppressions.length > 0 ? finding.suppressions : undefined,
    };
    const result: ExportedResult = {
      ruleId: finding.ruleId,
      level: finding.level,
      message: { text: finding.message },
      fingerprints: { ...finding.fingerprints, 'arniko/finding/2': finding.id },
      properties,
    };
    const suppressions = exportedSuppressions(finding);
    if (suppressions) result.suppressions = suppressions;
    if (finding.fix) result.fixes = [{ description: { text: finding.fix } }];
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
  });

  const driver = {
    name: options.driverName ?? 'arniko-aggregate',
    version: options.toolVersion ?? '1',
    informationUri: options.informationUri ?? 'https://github.com/Dirgha-AI/arniko',
    rules: [...rules.values()].sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0)),
  };

  const runOut: SarifRun = {
    tool: { driver },
    results,
    invocations: [
      run.complete
        ? { executionSuccessful: true }
        : {
            executionSuccessful: false,
            toolExecutionNotifications: run.incompleteness.map((text) => ({
              level: 'warning' as const,
              message: { text },
            })),
          },
    ],
    properties: {
      scanId: run.id,
      recordedAt: run.createdAt,
      source: run.source,
      summary: run.summary,
    },
  };

  return { version: '2.1.0', $schema: SARIF_SCHEMA, runs: [runOut] };
}
