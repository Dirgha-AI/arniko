/**
 * Findings for the policy tests.
 *
 * `ContractFinding` is a discriminated union whose members carry evidence for
 * their state, which is right for the product and noise for a gate test that
 * only reads id, severity, state and location. The helper fills a valid shape
 * and lets a test name the fields it is about.
 */

import type { ContractDocument, ContractFinding, FindingState, Severity } from '../../src/contract/types.js';

let counter = 0;

export interface FindingOverrides {
  id?: string;
  scanner?: string;
  rule?: string | null;
  title?: string;
  message?: string;
  severity?: Severity;
  state?: FindingState;
  file?: string | null;
  line?: number | null;
  cwe?: string | null;
  suppression?: ContractFinding['suppression'];
}

export function finding(overrides: FindingOverrides = {}): ContractFinding {
  counter += 1;
  const state = overrides.state ?? 'present';
  const value = {
    id: overrides.id ?? `fnd_${String(counter).padStart(16, '0')}`,
    scanner: overrides.scanner ?? 'test-scanner',
    rule: overrides.rule === undefined ? 'TEST-001' : overrides.rule,
    severity: overrides.severity ?? 'high',
    title: overrides.title ?? 'a test finding',
    message: overrides.message ?? 'a test finding message',
    location:
      overrides.file === null
        ? null
        : { file: overrides.file ?? 'src/app.ts', line: overrides.line === undefined ? 1 : overrides.line, column: null },
    path: null,
    excerpt: null,
    remediation: null,
    cwe: overrides.cwe ?? null,
    owasp: null,
    category: null,
    ruleSource: null,
    judgement: {
      verdict: state,
      confidence: 'high',
      rule: 'scanner_reported',
      evidence: [],
      model: { agreement: 'none', verdict: null, dissent: [] },
      disagreement: null,
      judges: [],
    },
    suppression: overrides.suppression ?? null,
    state,
    stateSupport: { kind: 'scanner_output', ref: 'test' },
  };
  return value as unknown as ContractFinding;
}

export function documentOf(findings: ContractFinding[]): ContractDocument {
  return { findings } as ContractDocument;
}
