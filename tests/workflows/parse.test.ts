/**
 * Reading a workflow.
 *
 * The promises: YAML and JSON are both read by one parser with one set of
 * limits, a malformed file is a refusal with a reason rather than an empty
 * document, and a file that cannot be read is `unreadable` rather than a
 * workflow with no steps.
 */

import { describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MAX_WORKFLOW_BYTES, loadWorkflow, parseWorkflow } from '../../src/workflows/index.js';

const YAML = `
version: 1
id: baseline
description: a scan and a proof
steps:
  - id: scan-app
    type: scan
    with:
      target: src
      tools: [opengrep]
  - id: verify-sqli
    type: verify
    needs: [scan-app]
    with:
      finding:
        file: src/app.py
        line: 42
        cwe: CWE-89
`;

describe('parsing a workflow', () => {
  it('reads YAML into a checked document', () => {
    const check = parseWorkflow(YAML, 'baseline.yml');
    expect(check.ok).toBe(true);
    if (!check.ok) return;
    expect(check.document.id).toBe('baseline');
    expect(check.document.description).toBe('a scan and a proof');
    expect(check.document.steps.map((step) => step.id)).toEqual(['scan-app', 'verify-sqli']);
    expect(check.document.steps[1]?.needs).toEqual(['scan-app']);
  });

  it('reads JSON as YAML 1.2, which is a superset', () => {
    const check = parseWorkflow(
      JSON.stringify({ version: 1, id: 'json-workflow', steps: [{ id: 'scan', type: 'scan', with: { target: '.' } }] }),
    );
    expect(check.ok).toBe(true);
    if (check.ok) expect(check.document.id).toBe('json-workflow');
  });

  it('refuses a document that is a list', () => {
    const check = parseWorkflow('- version: 1\n- id: nope\n', 'list.yml');
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.issues[0]?.code).toBe('unsupported_format');
    expect(check.issues[0]?.message).toContain('not a mapping');
  });

  it('refuses malformed YAML and keeps the file name in the message', () => {
    const check = parseWorkflow('version: 1\n  id: broken\n', 'broken.yml');
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.issues[0]?.code).toBe('unsupported_format');
    expect(check.issues[0]?.message).toContain('broken.yml');
    expect(check.issues[0]?.message).toContain('not a YAML or JSON workflow');
  });

  it('refuses an empty file rather than inventing a workflow', () => {
    const check = parseWorkflow('', 'empty.yml');
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.issues[0]?.code).toBe('unsupported_format');
  });

  it('refuses a file past the workflow input cap', () => {
    const check = parseWorkflow('x'.repeat(MAX_WORKFLOW_BYTES + 1), 'huge.yml');
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.issues[0]?.code).toBe('unsupported_format');
    expect(check.issues[0]?.message).toMatch(/input limit/);
  });

  it('refuses a document nested past the workflow depth limit', () => {
    let value = '1';
    for (let i = 0; i < 40; i += 1) value = `[${value}]`;
    const check = parseWorkflow(`version: 1\nid: deep\nsteps: ${value}\n`, 'deep.yml');
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.issues[0]?.code).toBe('unsupported_format');
  });
});

describe('loading a workflow file', () => {
  it('loads a real file', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-workflow-'));
    const file = join(directory, 'baseline.yml');
    writeFileSync(file, YAML);
    try {
      const check = loadWorkflow(file);
      expect(check.ok).toBe(true);
      if (check.ok) expect(check.document.id).toBe('baseline');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('reports a missing file as unreadable, never as an empty workflow', () => {
    const file = join(tmpdir(), 'arniko-workflow-does-not-exist.yml');
    const check = loadWorkflow(file);
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.issues[0]?.code).toBe('unreadable');
    expect(check.issues[0]?.path).toBe(file);
    expect(check.issues[0]?.message).toContain('could not be read');
  });
});
