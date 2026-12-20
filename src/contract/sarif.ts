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
 *
 * Locations are repo-relative POSIX URIs against `%SRCROOT%`, and the stable
 * identity in `partialFingerprints` is derived from the same normalized path,
 * so relocating a checkout does not reopen every alert.
 */

import { createHash } from 'node:crypto';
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
  helpUri: string;
  help?: { text: string };
  properties?: { tags: string[]; compliance?: Partial<Record<Framework, string[]>> };
}

export interface SarifFix {
  description: { text: string };
  /**
   * Optional per SARIF 2.1.0 (`fix.artifactChanges`). Arniko's own emitter always
   * sets it to a zero-width no-op edit: suggestions are data and no patch is
   * executed. A re-imported fix from another producer may omit it.
   */
  artifactChanges?: Array<{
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

export interface SarifSuppression {
  kind: 'inSource' | 'external';
  justification?: string;
  properties?: Record<string, unknown>;
}

export interface SarifResult {
  ruleId: string;
  ruleIndex?: number;
  level: 'error' | 'warning' | 'note' | 'none';
  message: { text: string };
  locations?: Array<{
    physicalLocation: {
      artifactLocation: { uri: string; uriBaseId?: string };
      region?: { startLine: number; startColumn?: number };
    };
  }>;
  partialFingerprints?: Record<string, string>;
  /**
   * Deprecated mirror kept for one minor release. New consumers read
   * `partialFingerprints`; these keys stay so an existing upload does not lose
   * the identities it already deduped.
   */
  fingerprints?: Record<string, string>;
suppressions?: SarifSuppression[];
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
    driver: {
      name: string;
      version: string;
      semanticVersion?: string;
      organization?: string;
      informationUri: string;
      rules: SarifRule[];
    };
  };
  originalUriBaseIds?: Record<string, { uri: string; uriBaseId?: string }>;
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

const LEVEL_RANK: Record<'error' | 'warning' | 'note' | 'none', number> = {
  error: 3,
  warning: 2,
  note: 1,
  none: 0,
};

/** The rule a finding belongs to: its CWE, else the scanner's own rule id. */
export function sarifRuleId(finding: ContractFinding): string {
  return finding.cwe ?? finding.rule ?? `${finding.scanner}-${finding.id}`;
}

/** A deterministic, URL- and identifier-safe slug for a rule id. */
export function ruleSlug(ruleId: string): string {
  const slug = ruleId
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return slug || 'rule';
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

// ─── Path normalization and URI encoding ────────────────────────────────────

function toPosix(input: string): string {
  return input.replace(/\\/g, '/');
}

function normaliseDrive(input: string): string {
  return input.replace(/^([a-zA-Z]):/, (_, letter: string) => `${letter.toUpperCase()}:`);
}

function collapseSegments(segments: string[]): string[] | null {
  const out: string[] = [];
  for (const segment of segments) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (out.length === 0) return null;
      out.pop();
    } else out.push(segment);
  }
  return out;
}

function basenameOf(input: string): string {
  const parts = toPosix(input)
    .split('/')
    .filter((part) => part !== '' && part !== '.' && part !== '..');
  return parts.at(-1) ?? 'artifact';
}

interface CanonicalPath {
  path: string;
  absolute: boolean;
}

function canonicalPosix(input: string): CanonicalPath {
  const posix = normaliseDrive(toPosix(input.trim()));
  const unc = posix.startsWith('//');
  const driveMatch = /^([A-Z]:)(?:\/|$)/.exec(posix);
  const drive = driveMatch?.[1] ?? '';
  const rest = drive ? posix.slice(drive.length) : posix;
  const absolute = Boolean(drive) || rest.startsWith('/');
  const segments = collapseSegments(rest.split('/'));
  const joined = segments ? segments.join('/') : '';
  if (drive) return { path: joined ? `${drive}/${joined}` : `${drive}/`, absolute: true };
  if (unc) return { path: `//${joined}`, absolute: true };
  if (absolute) return { path: joined ? `/${joined}` : '/', absolute: true };
  return { path: joined, absolute: false };
}

export interface NormalisedArtifactPath {
  /** Repo-relative POSIX path, or `external/<basename>` when outside the root. */
  path: string;
  /** True when the reported path was absolute outside the scan root or escaped it. */
  outside: boolean;
  /** The path as reported, kept only for the outside-root property. */
  original: string;
}

/**
 * Normalizes a reported path against the scan target.
 *
 * The result never starts with `/` or a drive letter and never contains a
 * `..` segment. A path outside the root becomes `external/<basename>`, so an
 * upload cannot point a code-scanning consumer at a machine-local path.
 */
export function normaliseArtifactPath(file: string, root?: string | null): NormalisedArtifactPath {
  const original = file;
  const filePath = canonicalPosix(file);
  if (!filePath.path) {
    return { path: `external/${basenameOf(file)}`, outside: true, original };
  }

  const rootPath = root ? canonicalPosix(root) : null;

  if (filePath.absolute) {
    if (rootPath?.absolute) {
      const rootValue = rootPath.path;
      const matches =
        rootValue === '/'
          ? filePath.path.startsWith('/')
          : filePath.path === rootValue || filePath.path.startsWith(`${rootValue}/`);
      if (matches) {
        const relative = rootValue === '/' ? filePath.path.slice(1) : filePath.path.slice(rootValue.length + 1);
        const segments = collapseSegments(relative.split('/'));
        if (segments && segments.length > 0) {
          return { path: segments.join('/'), outside: false, original };
        }
      }
    }
    return { path: `external/${basenameOf(filePath.path)}`, outside: true, original };
  }

  let relative = filePath.path;
  if (rootPath && !rootPath.absolute && rootPath.path) {
    if (relative === rootPath.path) relative = '';
    else if (relative.startsWith(`${rootPath.path}/`)) relative = relative.slice(rootPath.path.length + 1);
  }
  const segments = collapseSegments(relative.split('/'));
  if (!segments || segments.length === 0) {
    return { path: `external/${basenameOf(filePath.path)}`, outside: true, original };
  }
  return { path: segments.join('/'), outside: false, original };
}

/**
 * Encodes a relative POSIX path as a URI reference.
 *
 * Each segment is percent-encoded separately so `/` separators survive, spaces
 * become `%20`, and non-ASCII text is UTF-8 encoded. Windows separators become
 * `/` and a leading slash or drive is stripped.
 */
export function encodeRelativeUri(relativePath: string): string {
  const posix = normaliseDrive(toPosix(relativePath))
    .replace(/^[A-Z]:\//, '')
    .replace(/^\/+/, '');
  return posix
    .split('/')
    .filter((segment) => segment !== '' && segment !== '.')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

// ─── Fingerprints ───────────────────────────────────────────────────────────

function sha256Base64(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('base64');
}

/**
 * The stable partial fingerprint GitHub code scanning dedupes on.
 *
 * The key is the scanner, rule id, normalized repo-relative path, line and
 * title joined by NUL. It contains no absolute root, so relocating the checkout
 * leaves it unchanged, and it includes the path so two files with the same
 * title do not collide.
 */
export function partialFingerprint(finding: ContractFinding, scanRoot?: string | null): string {
  const normalised = finding.location ? normaliseArtifactPath(finding.location.file, scanRoot) : null;
  const relativePath = normalised?.path ?? '';
  const line = finding.location?.line ?? '';
  const key = [
    finding.scanner,
    finding.cwe ?? finding.rule ?? '',
    relativePath,
    line === null ? '' : String(line),
    finding.title,
  ].join('\u0000');
  return sha256Base64(key);
}

/**
 * The text the legacy `arniko/v1` fingerprint is derived from.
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

// ─── Rules, results and invocations ─────────────────────────────────────────

function cweNumberFor(ruleId: string, findings: ContractFinding[]): string | undefined {
  for (const finding of findings) {
    const number = finding.cwe ? /\d+/.exec(finding.cwe)?.[0] : undefined;
    if (number) return number;
  }
  return /CWE-(\d+)/i.exec(ruleId)?.[1];
}

function ruleFor(id: string, findings: ContractFinding[]): SarifRule {
  const finding = findings[0] as ContractFinding;
  const level = findings.reduce<'error' | 'warning' | 'note' | 'none'>((highest, entry) => {
    const candidate = LEVELS[entry.severity];
    return LEVEL_RANK[candidate] > LEVEL_RANK[highest] ? candidate : highest;
  }, 'none');

  const cweNumber = cweNumberFor(id, findings);
  const helpUri = cweNumber
    ? `https://cwe.mitre.org/data/definitions/${cweNumber}.html`
    : `https://github.com/Dirgha-AI/arniko/blob/main/docs/rules.md#${ruleSlug(id)}`;

  const title = finding.title || id;
  const helpText = [title, finding.remediation].filter((part): part is string => Boolean(part)).join('\n\n');

  const tags = [
    ...new Set(
      findings.flatMap((entry) =>
        [entry.owasp, 'arniko', entry.scanner].filter((tag): tag is string => Boolean(tag)),
      ),
    ),
  ].sort();

  const rule: SarifRule = {
    id,
    name: `arniko_${ruleSlug(id)}`,
    shortDescription: { text: title },
    fullDescription: { text: finding.message || title },
    defaultConfiguration: { level },
    helpUri,
    help: { text: helpText || title },
    properties: { tags },
  };

  // One rule id can be shared by findings that map to different controls, so a
  // rule only carries the mapping when every finding under it agrees.
  const mappings = new Set(findings.map((entry) => JSON.stringify(complianceFor(entry) ?? null)));
  if (mappings.size === 1) {
    const compliance = complianceFor(finding);
    if (compliance) rule.properties = { ...rule.properties, tags: rule.properties?.tags ?? [], compliance };
  }

  return rule;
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
    const kind = record.kind === 'inline' ? 'inSource' : 'external';
    return [
      {
        kind,
        justification: `${record.source} on ${record.recordedAt}: ${record.reason}`,
        properties: {
          'arniko/suppressionKind': kind,
          'arniko/suppressionSource': record.source,
          'arniko/suppressionExpires': record.expires,
        },
      },
    ];
  }
  // A suppression is a policy decision. Only an exclusion rule makes one.
  if (finding.state !== 'not_applicable') return undefined;
  if (finding.stateSupport.kind !== 'exclusion_rule') return undefined;
  const source = finding.stateSupport.ref;
  return [
    {
      kind: 'external',
      justification: `excluded by ${source}`,
      properties: {
        'arniko/suppressionKind': 'external',
        'arniko/suppressionSource': source,
        'arniko/suppressionExpires': null,
      },
    },
  ];
}

function resultFor(
  finding: ContractFinding,
  ruleIndex: number,
  normalised: NormalisedArtifactPath | null,
  occurrence: number,
  scanRoot: string | null,
  mode: NonNullable<SarifProjectionOptions['suppressions']>,
  extraProperties?: SarifProjectionOptions['extraProperties'],
): SarifResult {
  const ruleId = sarifRuleId(finding);
  const relativePath = normalised?.path ?? '';
  const result: SarifResult = {
    ruleId,
    ruleIndex,
    level: LEVELS[finding.severity],
    message: { text: finding.message },
    partialFingerprints: {
      'arniko/finding/v2': partialFingerprint(finding, scanRoot),
    },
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

  if (normalised && finding.location) {
    if (normalised.outside) {
      result.properties = { ...result.properties, 'arniko/originalPath': normalised.original };
    }
    const line = finding.location.line;
    const startLine = typeof line === 'number' && Number.isFinite(line) && line >= 1 ? Math.trunc(line) : 1;
    const column = finding.location.column;
    const startColumn =
      typeof column === 'number' && Number.isFinite(column) && column >= 1 ? Math.trunc(column) : undefined;
    result.locations = [
      {
        physicalLocation: {
          artifactLocation: { uri: encodeRelativeUri(normalised.path), uriBaseId: '%SRCROOT%' },
          region: {
            startLine,
            ...(startColumn !== undefined ? { startColumn } : {}),
          },
        },
      },
    ];
  }

  return result;
}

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

function semanticVersionOf(version: string): string | undefined {
  const match = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(version.trim());
  return match?.[1];
}

export function sarifRun(document: ContractDocument, options: SarifProjectionOptions = {}): SarifRun {
  const suppressionMode = options.suppressions ?? 'policy-exclusions';
  const scanTarget = document.scan.target;
  const scanRoot = scanTarget.kind === 'path' ? scanTarget.value : null;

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
  const ruleIndexById = new Map(rules.map((rule, index) => [rule.id, index]));

  const occurrenceCounts = new Map<string, number>();
  const results = document.findings.map((finding) => {
    const normalised = finding.location ? normaliseArtifactPath(finding.location.file, scanRoot) : null;
    const relativePath = normalised?.path ?? '';
    const baseKey = [
      finding.scanner,
      finding.rule ?? '',
      relativePath,
      finding.location?.line ?? '',
      finding.title,
      finding.message || finding.title,
    ].join('\u0000');
    const occurrence = (occurrenceCounts.get(baseKey) ?? 0) + 1;
    occurrenceCounts.set(baseKey, occurrence);
    return resultFor(
      finding,
      ruleIndexById.get(sarifRuleId(finding)) ?? 0,
      normalised,
      occurrence,
      scanRoot,
      suppressionMode,
      options.extraProperties,
    );
  });

  const version = options.toolVersion ?? document.engine.version;
  const semanticVersion = semanticVersionOf(version);
  const coverage = document.coverage as ContractDocument['coverage'] & {
    capabilities?: unknown;
    complete?: boolean;
  };

  return {
    tool: {
      driver: {
        name: options.driverName ?? 'arniko',
        version,
        ...(semanticVersion ? { semanticVersion } : {}),
        organization: 'Dirgha',
        informationUri: 'https://github.com/Dirgha-AI/arniko',
        rules,
      },
    },
    originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///' } },
    results,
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
        ...(coverage.capabilities !== undefined ? { capabilities: coverage.capabilities } : {}),
        ...(coverage.complete !== undefined ? { complete: coverage.complete } : {}),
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
