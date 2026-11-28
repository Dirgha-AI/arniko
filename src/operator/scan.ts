/**
 * The scan the operator runs, and the rule that a scan which did not finish is
 * not a scan with no findings.
 *
 * The orchestrator's own record is the input: its terminal status, its
 * per-scanner reports and its findings. Nothing is inferred here, and a timeout
 * throws rather than reporting the findings collected so far as the result —
 * those findings belong to a run that is still going, and a status built from
 * them would describe a scan that never ended.
 */

import type { ArnikoOrchestrator } from '../orchestrator.js';
import type { ParsedSpec } from './crd.js';
import type { ScanAttempt } from './outcome.js';

export interface ScanRunnerOptions {
  orchestrator: ArnikoOrchestrator;
  /** Seconds a single scan may take before it is reported as unfinished. */
  timeoutMs?: number;
  pollMs?: number;
  /** The identity a scan is filed under. Not a tenant: an operator's scan has none. */
  userId?: string;
}

const DEFAULT_TIMEOUT_MS = 30 * 60_000;
const DEFAULT_POLL_MS = 250;

export function createScanRunner(options: ScanRunnerOptions): (spec: ParsedSpec, name: string) => Promise<ScanAttempt> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const pollMs = options.pollMs ?? DEFAULT_POLL_MS;

  return async (spec: ParsedSpec): Promise<ScanAttempt> => {
    const scanId = await options.orchestrator.startScan(
      options.userId ?? 'system:arniko-operator',
      spec.targetType,
      spec.target,
      spec.tools ?? ['opengrep', 'trivy', 'bandit', 'betterleaks', 'trufflehog']
    );

    const startedAt = new Date();
    const deadline = Date.now() + timeoutMs;

    for (;;) {
      const details = await options.orchestrator.getScanDetails(scanId);
      if (!details) {
        throw new Error(`the orchestrator no longer holds scan ${scanId}, so its result cannot be read`);
      }
      if (details.status === 'completed' || details.status === 'failed') {
        const completedAt = details.completedAt ?? new Date();
        return {
          scanId,
          status: details.status,
          error: details.error ?? null,
          scanners: details.scanners,
          findings: details.findings,
          startedAt: details.startedAt ?? startedAt,
          completedAt,
          durationMs: details.durationMs ?? completedAt.getTime() - startedAt.getTime(),
        };
      }
      if (Date.now() > deadline) {
        throw new Error(`scan ${scanId} had not finished after ${Math.round(timeoutMs / 1000)}s, so it has no result`);
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  };
}
