/**
 * Running a workflow.
 *
 * The promises: steps run in plan order, a dependency's output reaches the
 * step that needs it, and every way a step can fail to run is a named cause.
 * A skip is never a success, a handler that throws does not crash the run, and
 * the report repeats byte for byte.
 */

import { describe, it, expect, vi } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import { checkWorkflow, runWorkflow } from '../../src/workflows/index.js';
import type { StepHandlers, WorkflowDocument } from '../../src/workflows/index.js';

function documentOf(value: Record<string, unknown>): WorkflowDocument {
  const check = checkWorkflow(value);
  if (!check.ok) throw new Error(JSON.stringify(check.issues));
  return check.document;
}

const TWO_STEPS = {
  version: 1,
  id: 'baseline',
  steps: [
    { id: 'scan-app', type: 'scan', with: { target: 'src' } },
    { id: 'verify-sqli', type: 'verify', needs: ['scan-app'], with: { finding: { file: 'src/app.py', line: 42 } } },
  ],
};

describe('a run that completes', () => {
  it('runs in plan order and passes a dependency output forward', async () => {
    const calls: string[] = [];
    const handlers: StepHandlers = {
      scan: async (request) => {
        calls.push(request.step.id);
        return { status: 'completed', output: { findings: 3 } };
      },
      verify: async (request) => {
        calls.push(request.step.id);
        expect(request.dependencies['scan-app']?.output).toEqual({ findings: 3 });
        return { status: 'completed', output: { verdict: 'proven' } };
      },
    };

    const report = await runWorkflow(documentOf(TWO_STEPS), { handlers });
    expect(calls).toEqual(['scan-app', 'verify-sqli']);
    expect(report.status).toBe('completed');
    expect(report.counts).toEqual({ completed: 2, failed: 0, skipped: 0 });
    expect(report.steps[1]?.output).toEqual({ verdict: 'proven' });
  });

  it('hands the handler a frozen document', async () => {
    let frozen = false;
    const document = documentOf(TWO_STEPS);
    await runWorkflow(document, {
      handlers: {
        scan: async (request) => {
          frozen = Object.isFrozen(request.step) && Object.isFrozen(document);
          return { status: 'completed' };
        },
        verify: async () => ({ status: 'completed' }),
      },
    });
    expect(frozen).toBe(true);
  });

  it('repeats byte for byte when the handlers answer the same way', async () => {
    const handlers: StepHandlers = {
      scan: async () => ({ status: 'completed', output: { findings: 3 } }),
      verify: async () => ({ status: 'completed', output: { verdict: 'proven' } }),
    };
    const first = canonicalJson(await runWorkflow(documentOf(TWO_STEPS), { handlers }));
    const second = canonicalJson(await runWorkflow(documentOf(TWO_STEPS), { handlers }));
    expect(first).toBe(second);
  });
});

describe('a run that does not complete', () => {
  it('marks a failed step and skips its dependant with the cause named', async () => {
    const verify = vi.fn(async () => ({ status: 'completed' as const }));
    const report = await runWorkflow(documentOf(TWO_STEPS), {
      handlers: {
        scan: async () => ({ status: 'failed', reason: 'tool_missing: opengrep' }),
        verify,
      },
    });

    expect(report.status).toBe('failed');
    expect(report.steps[0]).toMatchObject({ status: 'failed', reason: 'tool_missing: opengrep' });
    expect(report.steps[1]).toMatchObject({
      status: 'skipped',
      reason: 'dependency_not_completed: scan-app',
    });
    expect(verify).not.toHaveBeenCalled();
    expect(report.counts).toEqual({ completed: 0, failed: 1, skipped: 1 });
  });

  it('skips a step whose handler is not registered, and is partial rather than completed', async () => {
    const report = await runWorkflow(documentOf(TWO_STEPS), { handlers: {} });
    expect(report.status).toBe('partial');
    expect(report.steps[0]).toMatchObject({ status: 'skipped', reason: 'handler_not_registered' });
    expect(report.steps[1]).toMatchObject({
      status: 'skipped',
      reason: 'dependency_not_completed: scan-app',
    });
    expect(report.counts).toEqual({ completed: 0, failed: 0, skipped: 2 });
  });

  it('turns a handler throw into a failed step, not a crashed run', async () => {
    const report = await runWorkflow(documentOf(TWO_STEPS), {
      handlers: {
        scan: async () => {
          throw new Error('spawn failed\nsecond line');
        },
        verify: async () => ({ status: 'completed' }),
      },
    });
    expect(report.status).toBe('failed');
    expect(report.steps[0]?.reason).toBe('handler_threw: spawn failed second line');
    expect(report.steps[1]?.reason).toBe('dependency_not_completed: scan-app');
  });

  it('refuses a success-shaped answer the contract does not allow', async () => {
    const report = await runWorkflow(documentOf(TWO_STEPS), {
      handlers: {
        scan: async () => ({ status: 'clean' }) as never,
        verify: async () => ({ status: 'completed' }),
      },
    });
    expect(report.steps[0]).toMatchObject({
      status: 'failed',
      reason: expect.stringContaining('handler_contract_violation'),
    });
  });

  it('refuses a failed answer with no reason', async () => {
    const report = await runWorkflow(documentOf(TWO_STEPS), {
      handlers: {
        scan: async () => ({ status: 'failed' }) as never,
        verify: async () => ({ status: 'completed' }),
      },
    });
    expect(report.steps[0]?.reason).toContain('needs a non-empty reason');
  });

  it('stops at a stricter caller limit without calling the extra handler', async () => {
    const verify = vi.fn(async () => ({ status: 'completed' as const }));
    const report = await runWorkflow(documentOf(TWO_STEPS), {
      handlers: { scan: async () => ({ status: 'completed' }), verify },
      maxSteps: 1,
    });
    expect(report.steps[0]?.status).toBe('completed');
    expect(report.steps[1]).toMatchObject({ status: 'skipped', reason: 'max_steps_exceeded' });
    expect(verify).not.toHaveBeenCalled();
    expect(report.counts).toEqual({ completed: 1, failed: 0, skipped: 1 });
  });

  it('refuses a caller limit that is not a positive integer', async () => {
    await expect(
      runWorkflow(documentOf(TWO_STEPS), { handlers: {}, maxSteps: 0 }),
    ).rejects.toThrow(/maxSteps must be a positive integer/);
  });
});
