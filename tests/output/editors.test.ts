/**
 * The single-line editor formats: Emacs and Vim.
 *
 * Both are one line per finding, one finding per line, with the state and the
 * suppression carried in the message so an editor list cannot present an
 * `unknown` row and a `reachable` row as the same claim.
 */

import { describe, expect, it } from 'vitest';
import { emacsFromContract, vimFromContract } from '../../src/exporters/editors.js';
import { renderReport } from '../../src/exporters/registry.js';
import { suppressedDocument } from './fixtures.js';

describe('the Emacs single-line format', () => {
  it('writes path:line:col:severity(rule):line text:message for every finding', async () => {
    const document = await suppressedDocument();
    const lines = emacsFromContract(document).split('\n');
    expect(lines).toHaveLength(document.findings.length);
    for (const line of lines) {
      expect(line).toMatch(/^[^:]+:\d+:\d+:(error|warning|info)\([^)]+\):.*:.* \[state: [a-z_]+\]/);
    }
  });

  it('maps severity to the Emacs word and carries the suppression', async () => {
    const document = await suppressedDocument();
    const body = emacsFromContract(document);
    expect(body).toContain('error(');
    expect(body).toContain('warning(');
    expect(body).toContain('info(');
    expect(body).toContain('Suppressed by baseline:');
    expect(body).toContain('[state: reachable]');
  });

  it('renders through the registry with a trailing newline and no embedded newline', async () => {
    const document = await suppressedDocument();
    const report = renderReport(document, 'emacs');
    expect(report.body.endsWith('\n')).toBe(true);
    expect(report.body.trimEnd().split('\n')).toHaveLength(document.findings.length);
    expect(report.machineReadable).toBe(true);
  });
});

describe('the Vim single-line format', () => {
  it('writes path:line:col:E|W|I:rule:message for every finding', async () => {
    const document = await suppressedDocument();
    const lines = vimFromContract(document).split('\n');
    expect(lines).toHaveLength(document.findings.length);
    for (const line of lines) {
      expect(line).toMatch(/^[^:]+:\d+:\d+:[EWI]:[^:]+:.* \[state: [a-z_]+\]/);
    }
  });

  it('maps severity to the Vim letter and carries the suppression', async () => {
    const document = await suppressedDocument();
    const body = vimFromContract(document);
    expect(body).toMatch(/:E:/);
    expect(body).toMatch(/:W:/);
    expect(body).toMatch(/:I:/);
    expect(body).toContain('Suppressed by vex:');
    expect(body).toContain('[state: not_applicable]');
  });

  it('renders an empty document as a single newline', async () => {
    const document = await suppressedDocument();
    const empty = { ...document, findings: [] };
    expect(renderReport(empty, 'vim').body).toBe('\n');
    expect(renderReport(empty, 'emacs').body).toBe('\n');
  });
});
