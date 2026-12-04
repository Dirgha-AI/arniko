/**
 * The dry run.
 *
 * The promises: it prints the resolved order and arguments, it says nothing
 * executed, it reports handler registration only when it was told, and it is
 * byte-identical for the same document.
 */

import { describe, it, expect, vi } from 'vitest';
import { checkWorkflow, dryRunWorkflow, renderDryRun } from '../../src/workflows/index.js';
import type { WorkflowDocument } from '../../src/workflows/index.js';

const SOURCE = {
  version: 1,
  id: 'baseline',
  description: 'scan then prove',
  steps: [
    { id: 'scan-app', type: 'scan', with: { target: 'src', tools: ['opengrep'] } },
    { id: 'verify-sqli', type: 'verify', needs: ['scan-app'], with: { finding: { file: 'src/app.py', line: 42 } } },
  ],
};

function documentOf(): WorkflowDocument {
  const check = checkWorkflow(SOURCE);
  if (!check.ok) throw new Error(JSON.stringify(check.issues));
  return check.document;
}

describe('what a dry run reports', () => {
  it('prints the order, the arguments and the limits', () => {
    const report = dryRunWorkflow(documentOf());
    expect(report.kind).toBe('dry_run');
    expect(report.workflowId).toBe('baseline');
    expect(report.description).toBe('scan then prove');
    expect(report.steps.map((step) => step.id)).toEqual(['scan-app', 'verify-sqli']);
    expect(report.steps[0]?.with).toEqual({ target: 'src', tools: ['opengrep'] });
    expect(report.steps[1]?.needs).toEqual(['scan-app']);
    expect(report.allowlist).toEqual(['scan', 'verify']);
    expect(report.limits).toEqual({ maxSteps: 24, steps: 2 });
  });

  it('says nothing executed', () => {
    expect(dryRunWorkflow(documentOf()).executed).toBe(0);
  });

  it('reports no description as null rather than omitting the field', () => {
    const check = checkWorkflow({
      version: 1,
      id: 'bare',
      steps: [{ id: 'scan', type: 'scan', with: { target: '.' } }],
    });
    if (!check.ok) throw new Error('expected a document');
    expect(dryRunWorkflow(check.document).description).toBeNull();
  });

  it('marks registration as not_checked when no handlers were given', () => {
    expect(dryRunWorkflow(documentOf()).steps.map((step) => step.handler)).toEqual([
      'not_checked',
      'not_checked',
    ]);
  });

  it('marks a missing handler without calling the one that exists', () => {
    const scan = vi.fn();
    const report = dryRunWorkflow(documentOf(), { handlers: { scan } });
    expect(report.steps.map((step) => step.handler)).toEqual(['registered', 'missing']);
    expect(scan).not.toHaveBeenCalled();
  });

  it('marks every step registered when every type has a handler', async () => {
    const scan = vi.fn(async () => ({ status: 'completed' as const }));
    const verify = vi.fn(async () => ({ status: 'completed' as const }));
    const report = dryRunWorkflow(documentOf(), { handlers: { scan, verify } });
    expect(report.steps.map((step) => step.handler)).toEqual(['registered', 'registered']);
    expect(scan).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();
  });
});

describe('dry-run determinism', () => {
  it('renders byte-identical text for the same document', () => {
    const first = renderDryRun(dryRunWorkflow(documentOf()));
    const second = renderDryRun(dryRunWorkflow(documentOf()));
    expect(first).toBe(second);
  });

  it('sorts keys in the rendered text', () => {
    const text = renderDryRun(dryRunWorkflow(documentOf()));
    expect(text.indexOf('"allowlist"')).toBeLessThan(text.indexOf('"description"'));
    expect(text.startsWith('{')).toBe(true);
  });
});
