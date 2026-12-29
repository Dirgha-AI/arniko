import type { ContractDocument } from '../contract/types.js';
import { langOf } from '../graph/languages.js';

/** Telemetry is off unless a selector or an authenticated registry context enables it. */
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

/** Only a named selection can follow the optional-value flag. */
export function metricsFlagValue(value: string | null): MetricsPreference {
  return preference(value ?? 'auto');
}

/** Native settings take precedence; the compatibility spelling is a fallback. */
export function resolveMetricsPreference(
  cli: MetricsPreference | null,
  env: Record<string, string | undefined> | NodeJS.ProcessEnv = process.env,
): MetricsPreference {
  if (cli !== null) return cli;
  const configured = env.ARNIKO_METRICS?.trim()
    ? { value: env.ARNIKO_METRICS, legacy: false }
    : { value: env.SEMGREP_SEND_METRICS, legacy: true };
  return configured.value?.trim() ? preference(configured.value, configured.legacy) : 'off';
}

export function metricsEnabled(mode: MetricsPreference, context: ConnectedContext): boolean {
  return mode === 'on' || (mode === 'auto' && context.registryRules && context.authenticated);
}

export interface ScanMetrics {
  schema: 'arniko.metrics/1';
  counts: { findings: number; ignored: number; reported: number };
  states: { exploitable: number; reachable: number; present: number; unreachable: number; not_applicable: number; unknown: number };
  /** Only a count. A digest of a predictable private rule id is still correlatable. */
  rules: { matched: number };
  features: string[];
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

/** The findings document never crosses the transport boundary. */
export function buildScanMetrics(input: {
  document: ContractDocument;
  targetFiles: readonly string[];
  selectedTools: readonly string[];
  /** Fixed registry vocabulary; unrecognized command-line text never leaves the process. */
  knownToolIds: readonly string[];
  warnings: number;
  /** Available only in a test child process, after the scan has produced its result. */
  projectionFault?: boolean;
}): ScanMetrics {
  const { document } = input;
  if (input.projectionFault) throw new Error('injected projection fault');
  const ignored = document.suppressions?.total ?? 0;
  return {
    schema: 'arniko.metrics/1',
    counts: { findings: document.findings.length, ignored, reported: document.findings.length - ignored },
    states: {
      exploitable: document.states.exploitable,
      reachable: document.states.reachable,
      present: document.states.present,
      unreachable: document.states.unreachable,
      not_applicable: document.states.not_applicable,
      unknown: document.states.unknown,
    },
    rules: {
      matched: new Set(
        document.findings
          .map((finding) => finding.rule)
          .filter((rule): rule is string => typeof rule === 'string' && rule.trim().length > 0),
      ).size,
    },
    features: [...new Set(input.selectedTools.filter((tool) => input.knownToolIds.includes(tool)))].sort(),
    languages: languageStats(input.targetFiles, document.coverage.analysis),
    outcomes: {
      scannerFailures: classes(document.scanners.filter((scanner) => scanner.status === 'failed').map((scanner) => scanner.failureKind)),
      scannerSkips: classes(document.scanners.filter((scanner) => scanner.status === 'skipped').map((scanner) => scanner.skipReason)),
      warnings: input.warnings > 0 ? { scanner_accounting: input.warnings } : {},
    },
  };
}

type MetricsDelivery = { sent: true; status: number } | { sent: false; reason: string };

/** Bounded POST, with raw responses and raw transport errors kept out of logs. */
export async function deliverScanMetrics(input: {
  preference: MetricsPreference;
  context: ConnectedContext;
  endpoint: string | undefined;
  /** Optional configured endpoint credential. Never read from the URL or logged. */
  authToken?: string | undefined;
  /** Lazy: off or endpoint-free runs do not build a payload. */
  payload: () => ScanMetrics;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<MetricsDelivery> {
  try {
    if (!metricsEnabled(input.preference, input.context)) return { sent: false, reason: 'disabled' };
    if (!input.endpoint?.trim()) return { sent: false, reason: 'endpoint_missing' };
    let endpoint: URL;
    try {
      endpoint = new URL(input.endpoint);
      if (!['http:', 'https:'].includes(endpoint.protocol) || endpoint.username || endpoint.password) throw new Error('invalid');
    } catch {
      return { sent: false, reason: 'endpoint_invalid' };
    }
    let payload: ScanMetrics;
    try {
      payload = input.payload();
    } catch {
      return { sent: false, reason: 'projection_failed' };
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), input.timeoutMs ?? 2_000);
    try {
      const response = await (input.fetchImpl ?? fetch)(endpoint.toString(), {
        method: 'POST', redirect: 'error', signal: controller.signal,
        headers: {
          'content-type': 'application/json',
          ...(input.authToken?.trim() ? { authorization: `Bearer ${input.authToken.trim()}` } : {}),
        }, body: JSON.stringify(payload),
      });
      return response.ok ? { sent: true, status: response.status } : { sent: false, reason: `http_${response.status}` };
    } catch {
      return { sent: false, reason: 'request_failed' };
    } finally {
      clearTimeout(timeout);
    }
  } catch {
    return { sent: false, reason: 'metrics_failed' };
  }
}
