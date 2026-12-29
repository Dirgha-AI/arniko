/**
 * Opengrep Scanner Adapter
 *
 * Runs Opengrep static analysis for security vulnerabilities. Opengrep is a
 * drop-in fork of Semgrep OSS (`opengrep scan --config <rules> --json <target>`)
 * under the LGPL-2.1, so the rule format and the JSON report are Semgrep's.
 *
 * Three behaviours of the tool decide this adapter's shape:
 *
 * 1. **Rules are a licence decision as much as a configuration one.** Arniko's
 *    detection is the rules that fire, so a rule set is chosen through the
 *    rule-source registry (`ruleSources.ts`) rather than by pointing the
 *    engine at whatever `p/…` reference is convenient. The default is our own
 *    pack, which ships in this package and needs no network; an upstream set is
 *    opt-in, needs the operator's acceptance, and is excluded outright from a
 *    hosted deployment by the same licence gate that governs scanners.
 * 2. **One invocation per rule source, one finding per rule and location.** The
 *    engine does not record which `--config` produced a result, and a finding
 *    has to carry the source it came from, so each source is run on its own and
 *    its findings are tagged. Two packs that ship one rule id then report one
 *    match twice, which doubled every count downstream, so the tag is followed
 *    by a merge: the same rule on the same line is one finding, and it records
 *    every pack that claimed it.
 * 3. **A scan of nothing is not a clean scan.** Opengrep exits 0 when its rules
 *    could not be resolved, reporting the reason in `errors` with an empty
 *    result set, and it skips `tests/` and `vendor/` by default. Both land as
 *    `skipped` with the tool's own words.
 *
 * Requires: opengrep (https://github.com/opengrep/opengrep#installation).
 */

import { spawn } from 'child_process';
import { clampReason, failedResult, severityRank } from './contract.js';
import { runTool } from './execution.js';
import { classifyNativeExecutionError, sourceDiagnostic } from './executionErrors.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import { existsSync, readdirSync, statSync } from 'fs';
import * as path from 'path';
import { skippedResult } from './contract.js';
import {
  FIRST_PARTY_PREFIX,
  describeRulePlan,
  planRuleSources,
  provenanceOf,
  type PlannedRuleSource,
  type RulePlan,
} from './ruleSources.js';
import type { OpenGrepConfig, OpenGrepFinding, RuleProvenance, ScanResult, ScanSeverity, ScanTarget } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';
import { LANGUAGE_EXTENSIONS, languagePresence } from './languageCensus.js';

/**
 * The default rule source: Arniko's own pack.
 *
 * It replaced a list of `p/…` registry references, which fetched LGPL-2.1 plus
 * Commons Clause rules over the network on every scan — unshippable, and absent
 * on an air-gapped install. Exported by id rather than by path so a caller does
 * not have to know where the package put the rules.
 */
export const DEFAULT_RULE_SOURCE = 'arniko-core';

/** Environment variable an operator sets to a comma-separated rule-source list. */
export const RULES_ENV = 'OPENGREP_RULES';

interface OpenGrepRawResult {
  check_id?: string;
  path?: string;
  start?: { line?: number; col?: number };
  end?: { line?: number; col?: number };
  extra?: {
    severity?: string;
    message?: string;
    lines?: string;
    fingerprint?: string;
    metadata?: {
      fix?: string;
      cwe?: string | string[];
      owasp?: string | string[];
      category?: string;
    };
  };
}

export interface OpenGrepError {
  code?: string | number;
  level?: string;
  type?: string;
  message?: string;
  path?: string;
  rule_id?: string;
}

export interface OpenGrepOutput {
  results?: OpenGrepRawResult[];
  errors?: OpenGrepError[];
  paths?: { scanned?: string[] };
}

function firstOf(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/**
 * Parses `opengrep scan --json` output into findings.
 *
 * Exported so the parser can be tested against captured CLI output without
 * opengrep installed.
 */
export function parseOpenGrepOutput(output: OpenGrepOutput): OpenGrepFinding[] {
  return (output.results ?? []).map((raw) => mapOpenGrepResult(raw));
}

function mapOpenGrepResult(raw: OpenGrepRawResult): OpenGrepFinding {
  const metadata = raw.extra?.metadata ?? {};
  const file = String(raw.path ?? '');
  const line = raw.start?.line;

  return {
    // Opengrep's own fingerprint survives a line shift; a generated id does
    // not, and the finding is the same finding across two scans.
    id: raw.extra?.fingerprint || `${raw.check_id ?? 'opengrep'}:${file}:${line ?? 0}`,
    tool: 'opengrep',
    severity: mapOpenGrepSeverity(raw.extra?.severity),
    title: String(raw.check_id || 'Opengrep Finding'),
    description: String(raw.extra?.message || ''),
    remediation: metadata.fix || undefined,
    evidence: String(raw.extra?.lines || ''),
    location: {
      file,
      line,
      column: raw.start?.col,
    },
    cwe: firstOf(metadata.cwe),
    // Kept whole, because the merge has to know every weakness the rule claims:
    // two packs name different numbers of them for the same rule.
    ...(metadata.cwe ? { cweIds: Array.isArray(metadata.cwe) ? [...metadata.cwe] : [metadata.cwe] } : {}),
    owasp: firstOf(metadata.owasp),
    category: metadata.category,
    ruleId: String(raw.check_id || ''),
    ruleMessage: String(raw.extra?.message || ''),
    fix: metadata.fix || undefined,
  };
}

/** Opengrep's three levels → Arniko's scale. */
function mapOpenGrepSeverity(severity: string | undefined): ScanSeverity {
  switch (String(severity ?? '').toUpperCase()) {
    case 'ERROR':
      return 'high';
    case 'WARNING':
      return 'medium';
    case 'INFO':
      return 'low';
    default:
      return 'medium';
  }
}

/**
 * True when a rule source names something on disk rather than a registry
 * reference (`p/…`, `r/…`, `s/…` or `auto`), which is what the registry
 * prefixes are.
 */
export function isLocalRuleSource(source: string): boolean {
  return !/^(auto|p|r|s)\//i.test(source) && source !== 'auto';
}

/**
 * The rule references one run will pass to `--config`.
 *
 * Exported so the resolution order and the air-gapped path are tested without
 * spawning the binary. The order is the operator's: an explicit `configPath`,
 * then the configured list, then `ARNIKO_RULES_SOURCES`, then `OPENGREP_RULES`,
 * then the first-party pack. A source that may not run is simply absent, and
 * `planRuleSources` says why.
 */
export function resolveRuleSources(
  config: OpenGrepConfig = {},
  env: NodeJS.ProcessEnv = process.env
): string[] {
  return resolveRulePlan(config, env).used.map((planned) => planned.locator);
}

/** The plan behind `resolveRuleSources`, with the sources and the exclusions. */
export function resolveRulePlan(
  config: OpenGrepConfig = {},
  env: NodeJS.ProcessEnv = process.env
): RulePlan {
  return planRuleSources({ rules: config.rules, configPath: config.configPath }, env);
}

/** The configured rule sources that are paths but do not exist. */
export function missingRuleSources(sources: string[], cwd = process.cwd()): string[] {
  return sources.filter((source) => isLocalRuleSource(source) && !existsSync(path.resolve(cwd, source)));
}

/**
 * A rule id with the config path stripped off the front.
 *
 * Opengrep names a rule that came from a path `<config-path>.<rule-id>`, so the
 * same rule has a different id on a machine that installed the package
 * elsewhere. The suffix is the stable identity, and it is what a consumer gates
 * on and what SARIF dedupes by.
 */
export function stableRuleId(checkId: string, locator: string): string {
  const prefix = `${locator.replace(/^[\\/]+/, '').replace(/[\\/]/g, '.')}.`;
  if (checkId.startsWith(prefix)) return checkId.slice(prefix.length);
  const marker = checkId.lastIndexOf(FIRST_PARTY_PREFIX);
  return marker > 0 ? checkId.slice(marker) : checkId;
}

/** One source's findings, tagged with the source they came from. */
function tagFindings(findings: OpenGrepFinding[], planned: PlannedRuleSource): OpenGrepFinding[] {
  const provenance = provenanceOf(planned);
  return findings.map((finding) => {
    const ruleId = stableRuleId(finding.ruleId, planned.locator);
    return {
      ...finding,
      // The title is the rule id today; keeping it in step stops a table from
      // showing a path that exists on the machine that produced the report.
      title: finding.title === finding.ruleId ? ruleId : finding.title,
      ruleId,
      ruleSource: provenance,
    };
  });
}

/**
 * A CWE reduced to the identifier it names.
 *
 * Packs write the same CWE two ways: `CWE-22` and `CWE-22: Improper Limitation
 * of a Pathname to a Restricted Directory`. The identifier is the CWE; the
 * prose after it is a gloss. Comparing the raw strings would keep two results
 * apart that agree on the weakness, and comparing them as ids would merge two
 * that do not.
 */
function cweIdOf(cwe: string): string {
  const match = /\bCWE[-_ ]?(\d+)\b/i.exec(cwe);
  return match ? `CWE-${match[1]}` : '';
}

/** Every CWE identifier a result names, deduplicated and sorted. */
function cweIdsOf(finding: OpenGrepFinding): string[] {
  const named = finding.cweIds ?? (finding.cwe ? [finding.cwe] : []);
  const ids = new Set<string>();
  for (const cwe of named) {
    const id = cweIdOf(cwe);
    if (id) ids.add(id);
  }
  return [...ids].sort();
}

/**
 * Whether two results name the same weakness.
 *
 * One CWE in common is enough, because packs do not agree on how many to list:
 * the shared pack names `CWE-22` alone and the Python web pack names `CWE-22`
 * and `CWE-73` for the same rule. Requiring the lists to be equal would leave
 * that pair duplicated; requiring only a shared id still keeps two weaknesses
 * apart, because a result for `CWE-89` shares nothing with one for `CWE-22`.
 * Two results that name no CWE agree, and one that names none never agrees with
 * one that does.
 */
function shareWeakness(left: string[], right: string[]): boolean {
  if (left.length === 0 || right.length === 0) return left.length === right.length;
  return left.some((id) => right.includes(id));
}

/**
 * What makes two results candidates for the same finding.
 *
 * The rule that fired and where it fired. The rule source is deliberately absent:
 * two packs that ship one rule id match the same code on the same line, and that
 * is one finding reported twice, not two findings. The scanner's fingerprint is
 * absent because it cannot help across packs — opengrep derives it from the rule
 * as written, so one match under two packs carries two different fingerprints.
 *
 * Nothing here collapses a file or a line: two results on different lines of one
 * file, or the same rule in two files, are never in one bucket. The CWE is
 * compared inside the bucket rather than in this key, because a pack lists the
 * weaknesses it covers and the lists differ; `shareWeakness` decides.
 */
function claimKey(finding: OpenGrepFinding): string {
  return [finding.ruleId, finding.location?.file ?? '', finding.location?.line ?? 0].join('\u0000');
}

/** The strongest severity any claimant gave the finding. */
function strongestSeverity(entries: OpenGrepFinding[]): OpenGrepFinding['severity'] {
  return entries.reduce(
    (strongest, entry) => (severityRank(entry.severity) > severityRank(strongest) ? entry.severity : strongest),
    entries[0]?.severity ?? 'medium'
  );
}

/**
 * How two claims order against each other: by source id, then by locator.
 *
 * The locator is what tells two operator packs apart. Every operator directory
 * records the id `operator-supplied`, so the id alone would make the order of
 * two of them arbitrary and their claim counts indistinguishable.
 */
export function compareSources(left: RuleProvenance | undefined, right: RuleProvenance | undefined): number {
  const leftId = left?.id ?? '';
  const rightId = right?.id ?? '';
  if (leftId !== rightId) return leftId < rightId ? -1 : 1;
  const leftRef = left?.ref ?? '';
  const rightRef = right?.ref ?? '';
  return leftRef < rightRef ? -1 : leftRef > rightRef ? 1 : 0;
}

/**
 * One group of results as one finding.
 *
 * The canonical claimant is the one whose source id sorts first, so the fields a
 * reader sees — and the id — do not depend on which pack the operator listed
 * first. The severity is the strongest any claimant gave it: a defect two packs
 * disagree about is the defect the more serious one describes.
 */
function mergeClaims(entries: OpenGrepFinding[]): OpenGrepFinding {
  const claimants = [...entries].sort((a, b) => compareSources(a.ruleSource, b.ruleSource));
  const canonical = claimants[0];
  if (!canonical) throw new Error('opengrep: merged a group of no findings');
  const ruleSources = claimants.map((entry) => entry.ruleSource).filter((source) => source !== undefined);
  if (ruleSources.length === 0) return canonical;

  return {
    ...canonical,
    severity: strongestSeverity(claimants),
    ruleSource: canonical.ruleSource,
    ruleSources,
  };
}

/**
 * The findings one claim key yields.
 *
 * A source that reported one match for the key is claiming the same finding as
 * every other source that reported one, so those merge. A source that reported
 * two has two matches on that line, and nothing in the report says which of them
 * another pack's single match is. Pairing them by arrival order would attach one
 * match's provenance to the other and lose a finding — the pack whose source
 * list is wider reports a sink the narrower pack cannot see, and that sink is
 * exactly what it is there for. So every result from a source with more than one
 * match is kept as its own finding, and nothing claims a merge for it.
 */
function claimGroups(bucket: OpenGrepFinding[]): OpenGrepFinding[] {
  const bySource = new Map<string, OpenGrepFinding[]>();
  for (const finding of bucket) {
    // The locator, not the registry id: every operator directory records the id
    // `operator-supplied`, and two of them claiming one rule are two packs.
    const key = `${finding.ruleSource?.id ?? ''}\u0000${finding.ruleSource?.ref ?? ''}`;
    const entries = bySource.get(key) ?? [];
    entries.push(finding);
    bySource.set(key, entries);
  }

  const separate: OpenGrepFinding[] = [];
  const clusters: Array<{ claims: OpenGrepFinding[]; shared: string[] }> = [];
  // Sorted by source id, so the clusters a reader sees do not depend on the
  // order the operator listed the packs in.
  for (const id of [...bySource.keys()].sort()) {
    const entries = bySource.get(id) ?? [];
    if (entries.length !== 1) {
      separate.push(...entries);
      continue;
    }
    const claim = entries[0] as OpenGrepFinding;
    const weakness = cweIdsOf(claim);
    const cluster = clusters.find((candidate) => shareWeakness(candidate.shared, weakness));
    if (!cluster) {
      clusters.push({ claims: [claim], shared: weakness });
      continue;
    }
    cluster.claims.push(claim);
    cluster.shared = cluster.shared.filter((cwe) => weakness.includes(cwe));
  }

  return [...separate.map((entry) => mergeClaims([entry])), ...clusters.map((cluster) => mergeClaims(cluster.claims))];
}

/**
 * One finding per location and rule, however many packs claimed it.
 *
 * The adapter runs an invocation per rule source, so two packs that ship the
 * same rule id report the same match twice. Left alone that doubles the count in
 * every format, weights the risk score twice, and makes the gate count two
 * findings where the scanner reported one.
 */
export function mergeClaimedFindings(findings: OpenGrepFinding[]): OpenGrepFinding[] {
  const byKey = new Map<string, OpenGrepFinding[]>();
  const keys: string[] = [];

  for (const finding of findings) {
    const key = claimKey(finding);
    if (!byKey.has(key)) keys.push(key);
    const bucket = byKey.get(key) ?? [];
    bucket.push(finding);
    byKey.set(key, bucket);
  }

  return keys.flatMap((key) => claimGroups(byKey.get(key) ?? []));
}

export class OpenGrepScanner {
  private config: OpenGrepConfig;

  constructor(config: OpenGrepConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'opengrep';
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();

    let nativeLimits: string[];
    try {
      nativeLimits = resourceLimitArguments(this.config);
    } catch (error) {
      return failedResult(
        'opengrep',
        target,
        startedAt,
        `opengrep invalid configuration: ${error instanceof Error ? error.message : String(error)}`,
        [],
        'internal'
      );
    }

    const probe = await probeTool('opengrep', this.binary, ['--version'], 20_000);
    const unavailable = probeUnavailable(
      'opengrep',
      target,
      startedAt,
      probe,
      this.binary,
      ['--version'],
      'install from https://github.com/opengrep/opengrep#installation'
    );
    if (unavailable) return unavailable;

    const plan = resolveRulePlan(this.config);
    if (plan.used.length === 0) {
      // Nothing may run. That is a skip with the licence or acceptance reason,
      // never an empty completed scan: no rule set examined this tree.
      return skippedResult(
        'opengrep',
        target,
        startedAt,
        `opengrep has no rule source it may run: ${plan.excluded.map((entry) => `${entry.id}: ${entry.reason}`).join(' ')}`,
        // The refusal is a fact about the scan, so it goes where the contract
        // records rule sources: a run in which nothing may run and a run whose
        // rules found nothing are different answers, and only this one names why.
        { excludedRuleSources: plan.excluded }
      );
    }

    const missing = missingRuleSources(plan.used.map((planned) => planned.locator));
    if (missing.length > 0) {
      return skippedResult(
        'opengrep',
        target,
        startedAt,
        `opengrep rules not found: ${missing.join(', ')}; the first-party pack ships with this package, and ${RULES_ENV} names a local rule file or directory`
      );
    }

    const scanPath = this.config.path ?? target.identifier;

    // The default set carries packs written for one language each, and the
    // adapter pays an engine invocation per source. A Python scan runs the Java
    // pack for nothing: 119-127 ms measured, against 0.1-6 ms for the walk that
    // answers this. Only the default selection is filtered — a source an
    // operator named runs whether or not the target looks like it belongs.
    if (plan.fromDefault) {
      const dropped: PlannedRuleSource[] = [];
      plan.used = plan.used.filter((planned) => {
        const language = planned.source.language;
        if (!language) return true;
        if (languagePresence(scanPath, language) !== 'absent') return true;
        dropped.push(planned);
        return false;
      });
      for (const planned of dropped) {
        plan.excluded.push({
          id: planned.source.id,
          reason: `${planned.source.label} is written for ${planned.source.language}, and this target holds no ${LANGUAGE_EXTENSIONS[planned.source.language as keyof typeof LANGUAGE_EXTENSIONS].join(' or ')} file, so it was not run. An explicit rule selection runs it regardless.`,
        });
      }
    }

    const reported: OpenGrepFinding[] = [];
    const errors: OpenGrepError[] = [];
    const perSource: Array<{
      id: string;
      locator: string;
      findings: number;
      errors?: Array<{ reason: string; reasonCodes?: string[] }>;
      warnings?: Array<{ reason: string; reasonCodes?: string[] }>;
    }> = [];
    let filesScanned = 0;

    for (const planned of plan.used) {
      try {
        const run = await runTool(
          {
            tool: 'opengrep',
            bin: this.binary,
            args: this.scanArguments(scanPath, [planned.locator], nativeLimits),
            signals: SIGNALS['opengrep'],
            timeoutMs: this.config.timeoutMs,
          },
          (text) => this.readDocument(text)
        );

        if (run.outcome === 'failed') {
          // The sources that already ran found what they found; throwing those
          // away would lose real results to a later source's failure.
          return {
            ...failedResult(
              'opengrep',
              target,
              startedAt,
              `${planned.source.id}: ${run.reason}`,
              mergeClaimedFindings(reported),
              run.failureKind
            ),
            metadata: {
              ruleSources: [...perSource, {
                id: planned.source.id,
                locator: planned.locator,
                findings: 0,
                errors: [{ reason: run.reason, reasonCodes: [run.failureKind] }],
              }],
            },
          };
        }

        const parsed = run.report;
        const sourceErrors = parsed.errors ?? [];
        const failedSources = sourceErrors.filter((error) => this.isExecutionError(error));
        const warnings = sourceErrors.filter((error) => !this.isExecutionError(error));
        errors.push(...sourceErrors);
        filesScanned = Math.max(filesScanned, (parsed.paths?.scanned ?? []).length);
        const tagged = tagFindings(parseOpenGrepOutput(parsed), planned);
        reported.push(...tagged);
        // A source that reported its own errors applied its rules to part of
        // the tree, and the row says so: a count with no caveat would read as a
        // source that ran clean when it did not.
        perSource.push({
          id: planned.source.id,
          locator: planned.locator,
          findings: tagged.length,
          ...(failedSources.length > 0 ? { errors: failedSources.map(sourceDiagnostic) } : {}),
          ...(warnings.length > 0 ? { warnings: warnings.map(sourceDiagnostic) } : {}),
        });
      } catch (error) {
        return {
          scanId: randomUUID(),
          status: 'failed',
          tool: 'opengrep',
          target,
          findings: mergeClaimedFindings(reported),
          startedAt,
          completedAt: new Date(),
          durationMs: Date.now() - startedAt.getTime(),
          error: error instanceof Error ? error.message : String(error),
          failureKind: 'parse_error',
          metadata: {
            ruleSources: [...perSource, {
              id: planned.source.id,
              locator: planned.locator,
              findings: 0,
              errors: [{
                reason: error instanceof Error ? error.message : String(error),
                reasonCodes: ['parse_error'],
              }],
            }],
          },
        };
      }
    }

    // Classify the untrusted engine report by its structured type/code, never
    // by prose. A failed source keeps usable findings and is `failed`, not
    // `skipped`: no scanner ran is a different fact from partial execution.
    const executionErrors = errors.filter(this.isExecutionError);
    if (executionErrors.length > 0) {
      const classes = executionErrors.map((error) => classifyNativeExecutionError(
        [error.type, error.code].filter((value) => value !== undefined).map(String),
      ));
      return {
        ...failedResult(
          'opengrep', target, startedAt,
          `opengrep could not apply its rules to ${scanPath}: ${this.describeErrors(executionErrors)}`,
          mergeClaimedFindings(reported),
          classes.includes('canceled') ? 'timeout' : classes.every((kind) => kind === 'parser_error') ? 'parse_error' : 'internal',
        ),
        metadata: { excludedRuleSources: plan.excluded, ruleSources: perSource, filesScanned },
      };
    }

    // A source that read files and found nothing is not the same as a run in
    // which nothing was read. Neither may come back as a completed scan.
    if (reported.length === 0) {
      if (errors.length > 0) {
        return skippedResult(
          'opengrep',
          target,
          startedAt,
          `opengrep could not apply its rules to ${scanPath}: ${this.describeErrors(errors)}`,
          { excludedRuleSources: plan.excluded, ruleSources: perSource, filesScanned }
        );
      }

      if (filesScanned === 0) {
        return skippedResult(
          'opengrep',
          target,
          startedAt,
          `opengrep read no files under ${scanPath}; it skips tests/ and vendor/ by default, so pass --exclude overrides or scan a copy outside those paths`
        );
      }
    }

    // One result, however many of the sources that ran claimed it. The counts
    // below are the scan's, so every format, the risk score and the gate read
    // the finding once.
    const findings = mergeClaimedFindings(reported);
    const completedAt = new Date();
    return {
      scanId: randomUUID(),
      status: 'completed',
      tool: 'opengrep',
      target,
      findings,
      startedAt,
      completedAt,
      durationMs: completedAt.getTime() - startedAt.getTime(),
      metadata: {
        scannedPath: scanPath,
        ruleSources: perSource,
        // The packs themselves, with the version each declares: what a reader
        // cites and what the contract document records.
        rulePacks: describeRulePlan(plan).packs,
        // What the run did not use, so a reader can tell a first-party-only
        // scan from one that was configured to be broader and was not.
        excludedRuleSources: plan.excluded,
        filesScanned,
        resultCount: findings.length,
        // What the sources reported against what the scan kept, so a reader can
        // close the arithmetic instead of finding the two numbers disagree.
        ...(reported.length > findings.length ? { duplicatesMerged: reported.length - findings.length } : {}),
        ...(errors.length > 0 ? { warnings: this.describeErrors(errors) } : {}),
      },
    };
  }

  /** Parses a captured `opengrep scan --json` document. */
  parseOutput(stdout: string): OpenGrepFinding[] {
    if (!stdout.trim()) return [];
    return parseOpenGrepOutput(this.readDocument(stdout));
  }

  /**
   * The report document, or a thrown error.
   *
   * `{}` is the one empty document opengrep might write, and it has no `results`
   * key at all, so a document without the array is not its report.
   */
  private readDocument(stdout: string): OpenGrepOutput {
    const parsed = JSON.parse(stdout) as OpenGrepOutput;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.results)) {
      throw new Error('opengrep report has no `results` array');
    }
    return parsed;
  }

  private describeErrors(errors: OpenGrepError[]): string {
    return clampReason(
      errors
        .slice(0, 3)
        .map((error) => `${error.type ? `${error.type}: ` : ''}${error.message ?? 'unknown error'}`)
        .join('; ')
    );
  }

  /**
   * Whether the binary runs, answered once per process.
   *
   * Public so a scan can start every probe before it starts any scanner: the
   * probes are interpreter starts, and running them one at a time behind the
   * concurrency limit is what made them cost the scan.
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('opengrep', this.binary, ['--version'], 20_000)).kind === 'ok';
  }

  /** Only a known advisory native level may make a diagnostic non-blocking. */
  private isExecutionError(error: OpenGrepError): boolean {
    const level = error.level?.toLowerCase() ?? '';
    // A native type alone (including MATCH_INSUFFICIENT_RULE) is not evidence
    // that an error-level or unlevelled structured failure recovered.
    return !['warn', 'warning', 'info', 'information'].includes(level);
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(scanPath: string, rules: string[], nativeLimits: readonly string[]): string[] {
    const args: string[] = [
      'scan',
      '--json',
      this.config.useGitIgnore === false ? '--no-git-ignore' : '--use-git-ignore',
      '--quiet',
      ...nativeLimits,
    ];

    // Intra-file and cross-file taint. opengrep leaves both off unless asked, so
    // a rule written against a value that crosses a call in the same file
    // silently matches nothing. `--enable-interfile` is what makes the second
    // one take effect.
    if (this.config.interprocedural !== false) {
      args.push('--taint-intrafile', '--enable-interfile');
    }

    // Each ruleset needs its own --config; joining them with commas makes
    // opengrep read one bogus reference.
    for (const rule of rules) {
      for (const config of ruleConfigs(rule)) {
        args.push('--config', config);
      }
    }

    if (this.config.includePatterns?.length) {
      for (const pattern of this.config.includePatterns) {
        args.push('--include', pattern);
      }
    }

    if (this.config.excludePatterns?.length) {
      for (const pattern of this.config.excludePatterns) {
        args.push('--exclude', pattern);
      }
    }

    if (this.config.excludeRules?.length) {
      for (const ruleId of this.config.excludeRules) {
        args.push('--exclude-rule', ruleId);
      }
    }
    if (this.config.lang) {
      args.push('--lang', this.config.lang);
    }

    if (this.config.maxFileSize) {
      args.push('--max-target-bytes', String(this.config.maxFileSize));
    }

    if (this.config.jobs !== undefined) {
      args.push('--jobs', String(this.config.jobs));
    }

    if (this.config.projectRoot) {
      args.push('--project-root', this.config.projectRoot);
    }

    args.push(scanPath);
    return args;
  }
}

/** A fixture tree a rule pack keeps beside its rules (`rules/first-party/fixtures`). */
const FIXTURE_DIRECTORY = 'fixtures';

/** A rule YAML file, not an upstream test fixture such as `rule.test.yaml`. */
function isRuleYaml(name: string): boolean {
  if (!name.endsWith('.yml') && !name.endsWith('.yaml')) return false;
  return !name.endsWith('.test.yml') && !name.endsWith('.test.yaml');
}

/** Every rule YAML under a directory, at any depth, skipping fixture trees. */
function collectRuleFiles(directory: string): string[] {
  const entries = readdirSync(directory, { withFileTypes: true }).sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0
  );
  const files: string[] = [];
  for (const entry of entries) {
    const entryPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== FIXTURE_DIRECTORY) files.push(...collectRuleFiles(entryPath));
    } else if (entry.isFile() && isRuleYaml(entry.name)) {
      files.push(entryPath);
    }
  }
  return files;
}

/**
 * The `--config` values for one rule locator.
 *
 * opengrep loads a directory recursively, so a rule pack that keeps its test
 * fixtures beside the rules (`benchmark/rules/fixtures`, `rules/first-party/fixtures`)
 * hands the engine fixture YAML as if it were a rule file and the scan exits 7
 * with "Invalid YAML". A directory is therefore expanded to every rule YAML
 * under it, at any depth: upstream packs nest rules in `audit/` and `injection/`
 * subdirectories, and loading only the top level silently drops them.
 * `fixtures/` directories and `*.test.yaml`/`*.test.yml` test fixtures are left
 * out. A directory with no rule YAML in it is passed as-is so the engine reports
 * its own error.
 */
function ruleConfigs(locator: string): string[] {
  let isDirectory = false;
  try {
    isDirectory = statSync(locator).isDirectory();
  } catch {
    return [locator];
  }
  if (!isDirectory) return [locator];
  const found = collectRuleFiles(locator);
  return found.length > 0 ? found : [locator];
}

/** Native engine limits, validated once before availability probing or spawning. */
function resourceLimitArguments(config: OpenGrepConfig): string[] {
  const args: string[] = [];
  for (const [key, flag] of [
    ['maxMemoryMb', '--max-memory'],
    ['timeoutSeconds', '--timeout'],
    ['timeoutThreshold', '--timeout-threshold'],
  ] as const) {
    const value = config[key];
    if (value === undefined) continue;
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`${key} (${flag}) must be a non-negative safe integer; received ${String(value)}`);
    }
    args.push(flag, String(value));
  }
  return args;
}

export function createOpenGrepScanner(config: OpenGrepConfig = {}): OpenGrepScanner {
  return new OpenGrepScanner(config);
}
