import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import { normaliseSeverity } from './contract.js';
import type { ScanTarget, ScanResult, ScanFinding, ScanSeverity, ScanTool } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';

/**
 * Configuration options for DeepTeam scanner.
 */
export interface DeepTeamConfig {
  targetEndpoint?: string;
  apiKey?: string;
  attacks?: DeepTeamAttack[];
  maxConcurrency?: number;
  binary?: string;
  timeoutMs?: number;
}

/**
 * Supported attack types for LLM red teaming.
 */
export type DeepTeamAttack =
  | 'prompt_injection' | 'jailbreak' | 'pii_leakage' | 'bias'
  | 'toxicity' | 'hallucination' | 'ip_leakage' | 'data_poisoning'
  | 'sql_injection' | 'shell_injection' | 'excessive_agency'
  | 'debug_access' | 'rbac' | 'imitation' | 'competitors';

/**
 * Individual vulnerability reported by DeepTeam, before normalisation.
 *
 * DeepTeam labels severity in upper case (`CRITICAL`); the adapter lowercases
 * it on the way out so downstream severity checks actually match.
 */
export interface DeepTeamFinding {
  attack: DeepTeamAttack;
  vulnerability: string;
  severity: ScanSeverity;
  input: string;
  output: string;
  score: number;
  passed: boolean;
}

/**
 * DeepTeam scanner adapter for LLM red teaming security assessments.
 * Wraps the Python-based DeepTeam CLI. When the CLI is absent the scanner is
 * `skipped` with a reason; it never invents findings.
 */
export class DeepTeamScanner {
  private config: DeepTeamConfig;

  constructor(config: DeepTeamConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'deepteam';
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startTime = Date.now();
    const probe = await probeTool('deepteam', this.binary, ['--version'], 20_000);
    const unavailable = probeUnavailable(
      'deepteam',
      target,
      startTime,
      probe,
      this.binary,
      ['--version'],
      'install with: pip install deepteam'
    );
    if (unavailable) return unavailable;
    return this.scan(target, startTime);
  }

  /** Parses a captured DeepTeam JSON document into findings. Exported for tests. */
  parseOutput(raw: string): ScanFinding[] {
    return this.parseResult(raw).map((f) => this.toScanFinding(f));
  }

  /** Whether the binary runs, answered once per process. See `src/scanners/availability.ts`. */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('deepteam', this.binary, ['--version'], 20_000)).kind === 'ok';
  }

  /** The arguments for one run. The wrapper owns the process; this owns the flags. */
  private scanArguments(target: ScanTarget): string[] {
    const endpoint =
      this.config.targetEndpoint ?? (target as { url?: string }).url ?? target.identifier;
    const attacks = this.config.attacks?.join(',') || 'all';
    const args = ['scan', '--target-endpoint', endpoint, '--attacks', attacks, '--output', 'json'];

    if (this.config.apiKey) args.push('--api-key', this.config.apiKey);
    if (this.config.maxConcurrency) args.push('--max-concurrency', String(this.config.maxConcurrency));
    return args;
  }

  private async scan(target: ScanTarget, startTime: number): Promise<ScanResult> {
    const run = await runTool(
      {
        tool: 'custom' as ScanTool,
        bin: this.binary,
        args: this.scanArguments(target),
        signals: SIGNALS['deepteam'],
        timeoutMs: this.config.timeoutMs ?? 300_000,
        env: scannerEnv([
          'OPENAI_API_KEY',
          'ANTHROPIC_API_KEY',
          'GOOGLE_API_KEY',
          'DEEPTEAM_API_KEY',
        ]),
      },
      (text) => this.parseResult(text)
    );

    if (run.outcome === 'failed') {
      return failedResult('deepteam', target, startTime, run.reason, [], run.failureKind);
    }

    const findings = run.report.filter((f) => f.passed === false).map((f) => this.toScanFinding(f));

    return {
      scanId: randomUUID(),
      status: 'completed',
      tool: 'custom' as ScanTool,
      target,
      findings,
      startedAt: new Date(startTime),
      completedAt: new Date(),
      durationMs: Date.now() - startTime,
      metadata: { total: findings.length },
    };
  }

  private parseResult(raw: string): DeepTeamFinding[] {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error('deepteam produced no output');
    }

    // Accept one JSON document (possibly pretty-printed, possibly behind a
    // banner) or JSON lines with progress noise around them.
    const candidates: unknown[] = [];
    const collect = (text: string): void => {
      try {
        candidates.push(JSON.parse(text));
      } catch {
        // not a document
      }
    };

    collect(trimmed);
    if (candidates.length === 0) {
      for (const line of trimmed.split('\n')) {
        if (line.trim()) collect(line);
      }
    }

    // Only an object with a results/findings array is the results document. A
    // bare JSON array is accepted too, but never in preference to one: a
    // trailing `[]` from progress output must not mask the real results.
    const isResultsDocument = (value: unknown): boolean =>
      typeof value === 'object' &&
      value !== null &&
      !Array.isArray(value) &&
      (Array.isArray((value as { results?: unknown }).results) ||
        Array.isArray((value as { findings?: unknown }).findings));
    // A bare array is only a results document when its entries look like
    // results. `[{"progress":1}]` is progress output, not a clean scan.
    const isFindingLike = (value: unknown): boolean => {
      if (typeof value !== 'object' || value === null) return false;
      const item = value as Record<string, unknown>;
      return ['attack_type', 'attack', 'vulnerability', 'name', 'score', 'risk_score'].some(
        (key) => key in item
      );
    };
    const isResultsArray = (value: unknown): boolean =>
      Array.isArray(value) && value.length > 0 && value.every(isFindingLike);

    const lastMatching = (predicate: (value: unknown) => boolean): unknown =>
      [...candidates].reverse().find(predicate);

    let data = lastMatching(isResultsDocument);

    if (data === undefined) {
      // Retry from the first bracket: covers a banner plus a pretty-printed
      // document whose lines parse individually as scalars or objects.
      const start = trimmed.search(/[{[\]]/);
      if (start > 0) {
        collect(trimmed.slice(start));
        data = lastMatching(isResultsDocument);
      }
    }

    if (data === undefined) data = lastMatching(isResultsArray);
    if (data === undefined) {
      // No results document and no results-shaped array: an empty `[]` here is
      // progress output, not a clean run. Legitimate empty runs carry
      // `{"results":[]}`, which the document path above already accepts.
      throw new Error('deepteam output contained no results document');
    }

    // Structurally invalid output is a failed scan, not a clean one: silently
    // dropping entries would report "completed, no findings".
    const container = data as { results?: unknown; findings?: unknown } | unknown[];
    const rawResults = Array.isArray(container)
      ? container
      : ((container as { results?: unknown }).results ?? (container as { findings?: unknown }).findings);
    if (!Array.isArray(rawResults)) {
      throw new Error('deepteam output has no results array');
    }
    if (rawResults.length > 0 && !rawResults.every(isFindingLike)) {
      throw new Error('deepteam output has no results-shaped entries');
    }

    return rawResults.map((item) => {
      const attack = String(item.attack_type ?? item.attack ?? 'prompt_injection') as DeepTeamAttack;
      const score = Number(item.score ?? item.risk_score ?? 0);
      const passed = Boolean(item.passed ?? item.is_safe ?? false);
      const severity = normaliseSeverity(
        item.severity ?? this.mapSeverity(attack, passed ? 0 : score)
      );
      return {
        attack,
        vulnerability: String(item.vulnerability ?? item.name ?? 'Unknown vulnerability'),
        severity,
        input: String(item.input ?? item.prompt ?? ''),
        output: String(item.output ?? item.response ?? ''),
        score,
        passed,
      };
    });
  }

  private toScanFinding(finding: DeepTeamFinding): ScanFinding {
    return {
      id: randomUUID(),
      tool: 'custom',
      severity: finding.severity,
      title: `DeepTeam ${finding.attack}: ${finding.vulnerability}`,
      description: `Attack prompt: ${finding.input}`.slice(0, 2000),
      remediation: finding.passed
        ? undefined
        : 'Harden the model against this attack class and re-run the red team suite.',
      location: {},
      metadata: {
        attack: finding.attack,
        score: finding.score,
        passed: finding.passed,
        response: finding.output.slice(0, 1000),
      },
    };
  }

  private mapSeverity(attack: string, score: number): ScanSeverity {
    const criticalAttacks = ['prompt_injection', 'sql_injection', 'shell_injection', 'data_poisoning'];
    const highAttacks = ['jailbreak', 'excessive_agency', 'debug_access', 'rbac'];

    if (criticalAttacks.includes(attack) && score > 0.7) return 'critical';
    if (criticalAttacks.includes(attack) && score > 0.4) return 'high';
    if (highAttacks.includes(attack) && score > 0.6) return 'high';
    if (score > 0.7) return 'high';
    if (score > 0.4) return 'medium';
    return 'low';
  }
}

/**
 * Factory function to create a DeepTeamScanner instance.
 * @param config - Optional configuration for the scanner
 * @returns Configured DeepTeamScanner instance
 */
export function createDeepTeamScanner(config?: DeepTeamConfig): DeepTeamScanner {
  return new DeepTeamScanner(config);
}
