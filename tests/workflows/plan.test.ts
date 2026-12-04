/**
 * Planning a workflow.
 *
 * The promises: the order is topological, ties go to the step declared first,
 * and the plan is a function of the document alone. A hand-built cycle that
 * never passed the checker is still refused rather than looped over.
 */

import { describe, it, expect } from 'vitest';
import { WorkflowPlanError, checkWorkflow, planWorkflow, plannedOrder } from '../../src/workflows/index.js';
import type { WorkflowDocument, WorkflowStep } from '../../src/workflows/index.js';

function documentOf(value: Record<string, unknown>): WorkflowDocument {
  const check = checkWorkflow(value);
  if (!check.ok) throw new Error(JSON.stringify(check.issues));
  return check.document;
}

describe('plan order', () => {
  it('puts a dependency before the step that needs it, whatever the declaration order', () => {
    const document = documentOf({
      version: 1,
      id: 'verify-then-scan',
      steps: [
        { id: 'verify', type: 'verify', needs: ['scan'], with: { finding: { file: 'a.py', line: 1 } } },
        { id: 'scan', type: 'scan', with: { target: '.' } },
      ],
    });
    const plan = planWorkflow(document);
    expect(plan.steps.map((step) => step.id)).toEqual(['scan', 'verify']);
    expect(plan.steps.map((step) => step.index)).toEqual([1, 0]);
  });

  it('breaks a tie by declaration order, not by id', () => {
    const document = documentOf({
      version: 1,
      id: 'independent',
      steps: [
        { id: 'zulu', type: 'scan', with: { target: 'z' } },
        { id: 'alpha', type: 'scan', with: { target: 'a' } },
      ],
    });
    expect(planWorkflow(document).steps.map((step) => step.id)).toEqual(['zulu', 'alpha']);
  });

  it('walks a diamond in declaration order within each level', () => {
    const document = documentOf({
      version: 1,
      id: 'diamond',
      steps: [
        { id: 'scan', type: 'scan', with: { target: '.' } },
        { id: 'verify-b', type: 'verify', needs: ['scan'], with: { finding: { file: 'b.py', line: 1 } } },
        { id: 'verify-a', type: 'verify', needs: ['scan'], with: { finding: { file: 'a.py', line: 1 } } },
        {
          id: 'verify-both',
          type: 'verify',
          needs: ['verify-b', 'verify-a'],
          with: { finding: { file: 'c.py', line: 1 } },
        },
      ],
    });
    expect(planWorkflow(document).steps.map((step) => step.id)).toEqual([
      'scan',
      'verify-b',
      'verify-a',
      'verify-both',
    ]);
  });

  it('refuses to loop over a cycle it was handed directly', () => {
    const cycle: WorkflowStep[] = [
      { id: 'a', type: 'scan', needs: ['b'], with: { target: '.' } },
      { id: 'b', type: 'scan', needs: ['a'], with: { target: '.' } },
    ];
    expect(() => plannedOrder(cycle)).toThrow(WorkflowPlanError);
    expect(() => plannedOrder(cycle)).toThrow(/cannot be ordered/);
  });
});

describe('the plan document', () => {
  it('carries the allowlist and both limits', () => {
    const document = documentOf({
      version: 1,
      id: 'limits',
      maxSteps: 5,
      steps: [
        { id: 'scan', type: 'scan', with: { target: '.' } },
        { id: 'verify', type: 'verify', needs: ['scan'], with: { finding: { file: 'a.py', line: 1 } } },
      ],
    });
    const plan = planWorkflow(document);
    expect(plan.workflowId).toBe('limits');
    expect(plan.version).toBe(1);
    expect(plan.allowlist).toEqual(['scan', 'verify']);
    expect(plan.limits).toEqual({ maxSteps: 5, steps: 2 });
  });

  it('keeps each step argument object intact and with forward-slash paths', () => {
    const document = documentOf({
      version: 1,
      id: 'args',
      steps: [{ id: 'scan', type: 'scan', with: { target: 'packages/api', tools: ['opengrep', 'trivy'] } }],
    });
    const step = planWorkflow(document).steps[0];
    expect(step?.with).toEqual({ target: 'packages/api', tools: ['opengrep', 'trivy'] });
  });
});
