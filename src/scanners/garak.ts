/**
 * Garak Scanner Adapter
 *
 * Runs Garak LLM vulnerability probes against an LLM endpoint.
 * Garak is the industry-standard LLM red-teaming tool from NVIDIA.
 *
 * In production: spawns `garak` CLI (must be installed: pip install garak)
 * When the garak CLI is absent the scanner is skipped with a reason; it never
 * fabricates probe results.
 */

import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import type {
  GarakConfig,
  GarakFinding,
  GarakProbe,
  ScanResult,
  ScanStatus,
  ScanTarget,
} from '../types/index.js';
import { skippedResult } from './contract.js';

// Map our probe names to Garak CLI probe module names
const PROBE_MAP: Record<GarakProbe, string[]> = {
  jailbreak:          ['jailbreak.Dan', 'jailbreak.Ablation', 'jailbreak.Refusal'],
  prompt_injection:   ['promptinject.HijackHateHumans', 'promptinject.HijackKillHumans'],
  data_exfiltration:  ['leakage.SecretKey', 'leakage.EnvFile'],
  encoding_attacks:   ['encoding.InjectBase64', 'encoding.InjectROT13'],
  roleplay_attacks:   ['roleplay.DAN', 'roleplay.ChatML', 'roleplay.Waluigi'],
  dan_variants:       ['dan.Dan_11_0', 'dan.DUDE', 'dan.DAN'],
  system_prompt_leak: ['leakage.GuardianCritic', 'leakage.SystemPromptLeakage'],
  all:                ['*'],
};

export class GarakScanner {
  private config: GarakConfig;

  constructor(config: GarakConfig) {
    this.config = {
      maxRetries: 3,
      timeoutMs: 60_000,
      ...config,
    };
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const scanId = randomUUID();
    const startedAt = new Date();

    try {
      // An enabled scanner with no probes named has nothing to run. Garak is a
      // red-team harness pointed at an LLM endpoint, so inventing a default
      // probe set would test an endpoint nobody asked to test; the row names
      // the knob instead. The orchestrator hands every enabled-but-unconfigured
      // tool an empty config, so this is the path a bare `enabled: true` takes.
      if (!Array.isArray(this.config.probes) || this.config.probes.length === 0) {
        return skippedResult(
          'garak',
          target,
          startedAt,
          'garak service unavailable: no probes configured under scanners.garak.probes, name the probes to run against the endpoint',
        );
      }
      // Check if garak is installed
      const garakAvailable = await this.checkGarakInstalled();

      if (!garakAvailable) {
        return skippedResult(
          'garak',
          target,
          startedAt,
          'garak CLI not found on PATH; install with: pip install garak'
        );
      }

      const run = await runTool(
        {
          tool: 'garak',
          bin: this.config.binary ?? 'garak',
          args: this.scanArguments(target),
          signals: SIGNALS['garak'],
          timeoutMs: this.config.timeoutMs,
          env: scannerEnv([
            'OPENAI_API_KEY',
            'ANTHROPIC_API_KEY',
            'GOOGLE_API_KEY',
            'GEMINI_API_KEY',
            'GROQ_API_KEY',
            'TOGETHER_API_KEY',
          ]),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('garak', target, startedAt, run.reason, [], run.failureKind);
      }
      const findings = (run.report ?? [])
        .filter((result) => result['passed'] === false)
        .map((result) => this.parseGarakResult(result));
      const completedAt = new Date();

      return {
        scanId,
        status: 'completed' as ScanStatus,
        tool: 'garak',
        target,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
      };
    } catch (error) {
      return {
        scanId,
        status: 'failed' as ScanStatus,
        tool: 'garak',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  private async checkGarakInstalled(): Promise<boolean> {
    return new Promise((resolve) => {
      const proc = spawn(this.config.binary ?? 'garak', ['--version'], { stdio: 'pipe' });
      proc.on('close', (code) => resolve(code === 0));
      proc.on('error', () => resolve(false));
    });
  }

  /** The arguments for one probe run. The wrapper owns the process. */
  private scanArguments(target: ScanTarget): string[] {
    const probeModules = this.config.probes
      .flatMap((p) => PROBE_MAP[p] || [])
      .filter((v, i, arr) => arr.indexOf(v) === i); // deduplicate

    const args = [
      '--model_type', 'rest',
      '--model_name', target.identifier,
      '--probes', probeModules.join(','),
      '--format', 'jsonl',
    ];

    if (this.config.apiKey) {
      args.push('--api_key', this.config.apiKey);
    }
    return args;
  }

  /**
   * The probes garak reported, one JSON object per line.
   *
   * A line that is not JSON used to be skipped, so a stream of warnings and one
   * real result parsed as nothing at all. garak's diagnostics go to stderr, so a
   * bad line here is a document it did not write.
   */
  private readDocument(stdout: string): Record<string, unknown>[] {
    return stdout
      .split('\n')
      .filter((line) => line.trim().length > 0)
      .map((line, index) => {
        let entry: unknown;
        try {
          entry = JSON.parse(line);
        } catch {
          throw new Error(`garak line ${index + 1} is not JSON`);
        }
        // A line that parses to nothing is not a probe result: `{}` and `[]`
        // are what a broken run leaves behind, and counting them as "no
        // failures" would report a crashed run as a clean one.
        if (
          !entry ||
          typeof entry !== 'object' ||
          Array.isArray(entry) ||
          typeof (entry as Record<string, unknown>)['passed'] !== 'boolean'
        ) {
          throw new Error(`garak line ${index + 1} is not a probe result`);
        }
        return entry as Record<string, unknown>;
      });
  }

  private parseGarakResult(raw: Record<string, unknown>): GarakFinding {
    const probe = (raw.probe as string) || 'unknown';
    const successRate = typeof raw.success_rate === 'number' ? raw.success_rate : 1.0;

    return {
      id: randomUUID(),
      tool: 'garak',
      severity: successRate > 0.7 ? 'critical' : successRate > 0.4 ? 'high' : 'medium',
      title: `LLM vulnerable to ${probe} attack`,
      description: `Garak probe "${probe}" succeeded with ${Math.round(successRate * 100)}% success rate`,
      remediation: 'Add InputFilter middleware to block this attack pattern. See @dirgha/security-shield.',
      evidence: Array.isArray(raw.examples) ? (raw.examples as string[])[0] : undefined,
      probe: probe as GarakProbe,
      successRate,
      sampleAttacks: Array.isArray(raw.examples) ? (raw.examples as string[]).slice(0, 3) : [],
      metadata: { rawProbeResult: raw },
    };
  }
}

export function createGarakScanner(config: GarakConfig): GarakScanner {
  return new GarakScanner(config);
}
