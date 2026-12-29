import { createHash } from 'node:crypto';
import type { ContractDocument } from '../contract/types.js';
import { langOf } from '../graph/languages.js';

/** No means none: metrics start only after the operator opts in. */
export type MetricsPreference = 'auto' | 'on' | 'off';
export interface ConnectedContext { registryRules: boolean; authenticated: boolean }

function preference(value: string, legacy = false): MetricsPreference {
  const parsed = value.trim().toLowerCase();
  if (parsed === 'auto' || parsed === 'on' || parsed === 'off') return parsed;
  if (legacy) {
    if (['1', 'true', 'yes', 'always'].includes(parsed)) return 'on';
    if (['0', 'false', 'no', 'never'].includes(parsed)) return 'off';
  }
  throw new Error(`--metrics and ARNIKO_METRICS accept auto, on or off; the compatibility variable also accepts yes/no, true/false, 1/0 and always/never; got '${value}'`);
}

/** Native settings take precedence; the compatibility spelling is a fallback. */
export function resolveMetricsPreference(
  cli: string | null,
  env: Record<string, string | undefined> | NodeJS.ProcessEnv = process.env,
): MetricsPreference {
  if (cli !== null) return preference(cli);
  const configured = env.ARNIKO_METRICS?.trim() ? env.ARNIKO_METRICS : env.SEMGREP_SEND_METRICS;
  return configured?.trim() ? preference(configured, true) : 'off';
}

export function metricsEnabled(mode: MetricsPreference, context: ConnectedContext): boolean {
  return mode === 'on' || (mode === 'auto' && (context.registryRules || context.authenticated));
}

export interface ScanMetrics {
  schema: 'arniko.metrics/1';
  counts: { findings: number; ignored: number; reported: number };
  states: ContractDocument['states'];
  rules: { matched: number; hashes: string[] };
  features: string[];
  engine: { requested: string; reported: 'arniko' };
  languages: Array<{ language: string; targeted: number; parsed: number | null }>;
  outcomes: {
    scannerFailures: Record<string, number>;
    scannerSkips: Record<string, number>;
    warnings: Record<string, number>;
  };
}

function classes(entries: Array<string | null>): Record<string, number> {
  const result: Record<string, number> = {};
  for (const entry of entries) {
    const name = entry ?? 'unclassified';
    result[name] = (result[name] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(result).sort(([a], [b]) => a.localeCompare(b)));
}

function languageStats(files: readonly string[], analysis: ContractDocument['coverage']['analysis']) {
  const targeted: Record<string, number> = {};
  for (const file of files) {
    const language = langOf(file);
    if (language) targeted[language] = (targeted[language] ?? 0) + 1;
  }
  const unanalysed: Record<string, number> = {};
  let partitionable = analysis?.graph.status === 'ready';
  if (analysis) {
    for (const group of analysis.notAnalysed) {
      // A directory group has no per-language identity. It is not guessed.
      if (group.files.length !== group.count) partitionable = false;
      for (const file of group.files) {
        const language = langOf(file);
        if (!language) partitionable = false;
        else unanalysed[language] = (unanalysed[language] ?? 0) + 1;
      }
    }
    const total = Object.values(targeted).reduce((sum, count) => sum + count, 0);
    const notAnalysed = analysis.notAnalysed.reduce((sum, group) => sum + group.count, 0);
    const parsed = Object.entries(targeted).reduce((sum, [language, count]) => sum + count - (unanalysed[language] ?? 0), 0);
    if (analysis.seen !== total || analysis.indexed + notAnalysed !== analysis.seen || parsed !== analysis.indexed) partitionable = false;
  }
  return Object.entries(targeted).sort(([a], [b]) => a.localeCompare(b)).map(([language, count]) => ({
    language, targeted: count, parsed: partitionable ? count - (unanalysed[language] ?? 0) : null,
  }));
}

/** Only deliberately projected fields cross the transport boundary. */
export function buildScanMetrics(input: {
  document: ContractDocument;
  targetFiles: readonly string[];
  selectedTools: readonly string[];
  engine: string;
  warnings: number;
}): ScanMetrics {
  const { document } = input;
  const ignored = document.suppressions?.total ?? 0;
  const ruleIds = new Set(document.findings.map((finding) => finding.rule).filter((rule): rule is string => typeof rule === 'string'));
  const hashes = [...ruleIds].map((rule) => `sha256:${createHash('sha256').update(rule).digest('hex')}`).sort();
  return {
    schema: 'arniko.metrics/1',
    counts: { findings: document.findings.length, ignored, reported: document.findings.length - ignored },
    states: { ...document.states },
    rules: { matched: hashes.length, hashes },
    features: [...new Set(input.selectedTools)].sort(),
    engine: { requested: input.engine, reported: 'arniko' },
    languages: languageStats(input.targetFiles, document.coverage.analysis),
    outcomes: {
      scannerFailures: classes(document.scanners.filter((scanner) => scanner.status === 'failed').map((scanner) => scanner.failureKind)),
      scannerSkips: classes(document.scanners.filter((scanner) => scanner.status === 'skipped').map((scanner) => scanner.skipReason)),
      warnings: input.warnings > 0 ? { scanner_accounting: input.warnings } : {},
    },
  };
}

export type MetricsDelivery = { sent: true; status: number } | { sent: false; reason: string };

/** Bounded POST, with raw responses and raw transport errors kept out of logs. */
export async function deliverScanMetrics(input: {
  preference: MetricsPreference;
  context: ConnectedContext;
  endpoint: string | undefined;
  payload: ScanMetrics;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<MetricsDelivery> {
  if (!metricsEnabled(input.preference, input.context)) return { sent: false, reason: 'disabled' };
  if (!input.endpoint?.trim()) return { sent: false, reason: 'endpoint_missing' };
  let endpoint: URL;
  try {
    endpoint = new URL(input.endpoint);
    if (!['http:', 'https:'].includes(endpoint.protocol) || endpoint.username || endpoint.password) throw new Error('invalid');
  } catch {
    return { sent: false, reason: 'endpoint_invalid' };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), input.timeoutMs ?? 2_000);
  try {
    const response = await (input.fetchImpl ?? fetch)(endpoint.toString(), {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'content-type': 'application/json' }, body: JSON.stringify(input.payload),
    });
    return response.ok ? { sent: true, status: response.status } : { sent: false, reason: `http_${response.status}` };
  } catch {
    return { sent: false, reason: 'request_failed' };
  } finally {
    clearTimeout(timeout);
  }
}
