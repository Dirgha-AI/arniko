import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handleEngageCommand } from '../../src/engage/cli.js';
import { authorise, createEngagement, recordStep, start } from '../../src/engage/lifecycle.js';
import { buildEngagementReceipt } from '../../src/engage/receipt.js';
import { writeEngagement } from '../../src/engage/store.js';
import type { Budget, Engagement } from '../../src/engage/types.js';
import type { Mandate } from '../../src/scope/types.js';

const FIXED_NOW = new Date('2026-12-19T00:00:00.000Z');

const mandate: Mandate = {
  version: 1,
  id: 'mandate-report-1',
  authorisedBy: { name: 'Salik Shah', keyId: 'key-1' },
  issuedAt: '2026-12-19T00:00:00.000Z',
  notBefore: '2026-12-19T00:00:00.000Z',
  notAfter: '2026-12-20T00:00:00.000Z',
  selectors: [{ kind: 'host', value: 'api.example.com' }],
  methods: ['GET'],
  paths: [],
  ports: [443],
  allowInsecure: false,
  blastRadius: 'read-only',
  rateLimitPerMinute: 60,
  signature: 'sig',
};

const budget: Budget = {
  maxDurationMs: 60_000,
  maxSteps: 10,
  maxRequests: 100,
  maxSpendMinor: 1_000,
  currency: 'USD',
};

let dir: string;

function captureConsole(): string[] {
  const out: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  return out;
}

function storedEngagement(id = 'eng-report-1'): Engagement {
  const created = start(
    authorise(
      createEngagement({
        id,
        mandate,
        verification: { valid: true, failures: [], digest: 'sha256:deadbeef' },
        budget,
        plan: [{ id: 'step-1', class: 'sqli' }],
        now: FIXED_NOW,
      }),
    ),
    { now: FIXED_NOW },
  );
  return recordStep(created, {
    stepId: 'step-1',
    outcome: { kind: 'inconclusive', reason: 'no-discriminating-difference: candidate matched baseline' },
    now: FIXED_NOW,
  });
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-engage-cli-report-'));
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_NOW);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('arniko engage report', () => {
  it('missing --id or --store exits 1', async () => {
    let out = captureConsole();
    expect(await handleEngageCommand(['report', '--store', dir])).toBe(1);
    expect(out.join('\n')).toMatch(/--id is required/);

    vi.restoreAllMocks();
    out = captureConsole();
    expect(await handleEngageCommand(['report', '--id', 'eng-report-1'])).toBe(1);
    expect(out.join('\n')).toMatch(/--store is required/);
  });

  it('unknown engagement exits 1', async () => {
    const out = captureConsole();
    expect(await handleEngageCommand(['report', '--store', dir, '--id', 'nope-1'])).toBe(1);
    expect(out.join('\n')).toMatch(/No engagement nope-1/);
  });

  it('keeps only a known oracle reason, and reports an unknown one as step-errored', async () => {
    const created = start(
      authorise(
        createEngagement({
          id: 'eng-report-2',
          mandate,
          verification: { valid: true, failures: [], digest: 'sha256:deadbeef' },
          budget,
          plan: [{ id: 'step-1', class: 'sqli' }],
          now: FIXED_NOW,
        }),
      ),
      { now: FIXED_NOW },
    );
    // The stored reason is a plain string; a hand-edited store can hold one the
    // product never emits, and the report must not print it as a typed reason.
    const tampered = recordStep(created, {
      stepId: 'step-1',
      outcome: { kind: 'inconclusive', reason: 'invented-reason: from nowhere' },
      now: FIXED_NOW,
    });
    writeEngagement(dir, tampered);

    const out = captureConsole();
    expect(await handleEngageCommand(['report', '--store', dir, '--id', 'eng-report-2'])).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('step-errored');
    expect(text).toContain('invented-reason: from nowhere');
    expect(text).not.toContain('| inconclusive | invented-reason');
  });

  it('prints a stored engagement report with its receipt hash prefix and engagement id', async () => {    const engagement = storedEngagement();
    writeEngagement(dir, engagement);

    const receipts = buildEngagementReceipt({
      mandateDigest: engagement.mandateDigest,
      steps: engagement.steps.map((step) => ({
        stepId: step.id,
        outcome: step.outcome?.kind ?? 'unfinished',
      })),
    });
    const receiptPrefix = receipts[receipts.length - 1]!.hash.slice(0, 12);

    const out = captureConsole();
    const code = await handleEngageCommand(['report', '--store', dir, '--id', 'eng-report-1']);
    const text = out.join('\n');
    expect(code).toBe(0);
    expect(text).toContain('eng-report-1');
    expect(text).toContain(receiptPrefix);
    expect(text).toContain('# Engagement Report');
  });
});
