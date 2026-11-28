/**
 * The rule this operator exists to keep: a scan that could not run is not a scan
 * that found nothing.
 *
 * Each case here names the defect it prevents. If the code were reverted to a
 * plain "status completed means succeeded", the first three would still pass and
 * the rest would not — so read which ones assert a null.
 */

import { describe, expect, it } from 'vitest';
import { deriveOutcome, type ScanAttempt } from '../../src/operator/outcome.js';
import type { ScannerReport } from '../../src/types/index.js';

const started = new Date('2026-11-24T10:00:00.000Z');
const finished = new Date('2026-11-24T10:00:12.000Z');

const report = (tool: string, status: ScannerReport['status'], findings = 0): ScannerReport => ({
  tool,
  status,
  durationMs: 900,
  findings,
});

const attempt = (over: Partial<ScanAttempt>): ScanAttempt => ({
  scanId: 'scan-1',
  status: 'completed',
  scanners: [report('opengrep', 'completed')],
  findings: [],
  startedAt: started,
  completedAt: finished,
  durationMs: 12_000,
  ...over,
});

describe('deriveOutcome', () => {
  it('reports a completed scan that found nothing as succeeded, with a real zero', () => {
    const outcome = deriveOutcome(attempt({}));
    expect(outcome.phase).toBe('Succeeded');
    expect(outcome.reason).toBe('ScanCompleted');
    expect(outcome.lastRun.findings).toEqual({ total: 0, bySeverity: {} });
    expect(outcome.lastRun.analysed).toBe(true);
    expect(outcome.lastRun.error).toBeUndefined();
  });

  it('reports a failed scan as failed and never as succeeded', () => {
    const outcome = deriveOutcome(
      attempt({
        status: 'failed',
        error: 'trivy exited 2',
        scanners: [report('opengrep', 'completed'), report('trivy', 'failed')],
      })
    );
    expect(outcome.phase).toBe('Failed');
    expect(outcome.reason).toBe('ScanFailed');
    expect(outcome.lastRun.error).toBe('trivy exited 2');
    // One scanner did run, so the counts are a real record of what it saw.
    expect(outcome.lastRun.findings).toEqual({ total: 0, bySeverity: {} });
    expect(outcome.lastRun.partial).toBe(true);
  });

  it('refuses to call a run with no completed scanner a result, whatever its status says', () => {
    const outcome = deriveOutcome(
      attempt({
        // The dangerous case: the run's own status says completed, and no
        // scanner completed. A naive operator reports Succeeded with 0 findings.
        status: 'completed',
        scanners: [report('opengrep', 'skipped'), report('trivy', 'failed')],
      })
    );
    expect(outcome.phase).toBe('Failed');
    expect(outcome.reason).toBe('NothingAnalysed');
    expect(outcome.lastRun.findings).toBeNull();
    expect(outcome.lastRun.analysed).toBe(false);
    expect(outcome.message).toMatch(/0 completed, 1 skipped, 1 failed/);
  });

  it('refuses a run with no scanners at all, even a failed one', () => {
    const outcome = deriveOutcome(attempt({ status: 'failed', scanners: [], error: 'no scanner was requested' }));
    expect(outcome.phase).toBe('Failed');
    expect(outcome.reason).toBe('NothingAnalysed');
    expect(outcome.lastRun.findings).toBeNull();
    // The reason the scanners never started is kept, rather than replaced by
    // the generic sentence.
    expect(outcome.lastRun.error).toBe('no scanner was requested');
  });

  it('counts findings by severity and keeps them under a failed run', () => {
    const outcome = deriveOutcome(
      attempt({
        status: 'failed',
        scanners: [report('opengrep', 'completed', 2)],
        findings: [{ severity: 'critical' }, { severity: 'low' }, { severity: 'critical' }],
      })
    );
    expect(outcome.phase).toBe('Failed');
    expect(outcome.lastRun.findings).toEqual({ total: 3, bySeverity: { critical: 2, low: 1 } });
    // No error was reported on the attempt, so the message stands in for it
    // rather than leaving a failed run with no explanation.
    expect(outcome.message).toBe('the scan failed after some scanners reported');
  });

  it('keeps findings from a run whose scanner reports were lost', () => {
    // No scanner report survived, but two findings did. A scanner looked, so
    // this is not a run that examined nothing, and its findings are not thrown
    // away.
    const outcome = deriveOutcome(
      attempt({ scanners: [], findings: [{ severity: 'high' }, { severity: 'medium' }] })
    );
    expect(outcome.phase).toBe('Succeeded');
    expect(outcome.lastRun.analysed).toBe(true);
    expect(outcome.lastRun.findings).toEqual({ total: 2, bySeverity: { high: 1, medium: 1 } });
  });

  it('never emits a clean or clean-equivalent field', () => {
    const outcome = deriveOutcome(attempt({}));
    const keys = Object.keys(outcome.lastRun);
    for (const banned of ['clean', 'passed', 'ok', 'status']) {
      expect(keys).not.toContain(banned);
    }
  });
});
