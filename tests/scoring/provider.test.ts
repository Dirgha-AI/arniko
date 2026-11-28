/**
 * The provider boundaries reachability and exposure come through.
 *
 * Reachability is the graph's answer, and the graph has not landed: the shipping
 * provider must say `unknown` rather than guess, and a provider that does know
 * must be able to light the factor up without a change to scoring. Exposure comes
 * from the deployment descriptors in the target, so a finding that names a
 * deployed service scores on evidence and one that does not stays unknown.
 */

import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import {
  UNKNOWN_REACHABILITY,
  findingRisk,
  fixedReachability,
  readDeploymentInventory,
} from '../../src/scoring/index.js';

const trees: string[] = [];

function composeTree(contents: string): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-provider-'));
  trees.push(root);
  writeFileSync(join(root, 'docker-compose.yml'), contents);
  return root;
}

afterAll(() => {
  while (trees.length > 0) rmSync(trees.pop()!, { recursive: true, force: true });
});

describe('the shipped reachability provider', () => {
  it('reports unknown for every finding, with the reason', () => {
    const verdict = UNKNOWN_REACHABILITY.resolve({ tool: 'opengrep', title: 'Command injection' });

    expect(verdict.state).toBe('unknown');
    expect(verdict.evidence).toContain('no reachability provider is configured');
  });

  it('leaves the factor assumed and the class conservative', () => {
    const risk = findingRisk({ severity: 'high' });

    expect(risk.reachability.provenance).toBe('assumed');
    expect(risk.reachability.value).toBe(0.5);
  });
});

describe('a provider that has an answer', () => {
  it('moves the class when it reports reachability', () => {
    const exposure = { risk: { exposure: 'internet', assetValue: 'production' } } as const;
    const assumed = findingRisk({ severity: 'high', metadata: exposure });
    const reachable = findingRisk(
      { severity: 'high', metadata: exposure },
      { reachability: fixedReachability({ state: 'reachable', evidence: 'graph path a→b' }) }
    );

    expect(assumed.sla).toBe('P2');
    expect(reachable.sla).toBe('P1');
    expect(reachable.reachability).toMatchObject({ value: 0.8, provenance: 'measured', source: 'graph' });
    expect(reachable.score).toBeGreaterThan(assumed.score);
  });

  it('excludes a finding a provider rules out, exactly as a declared state does', () => {
    const risk = findingRisk(
      { severity: 'high', metadata: { risk: { exposure: 'internet' } } },
      { reachability: fixedReachability({ state: 'not_applicable', evidence: 'Python-only rule on a Go service' }) }
    );

    expect(risk.sla).toBe('excluded');
    expect(risk.score).toBe(0);
  });

  it('still takes a provider verdict when the caller declared an unknown state', () => {
    const risk = findingRisk(
      { severity: 'high', metadata: { risk: { state: 'unknown' } } },
      { reachability: fixedReachability({ state: 'not_applicable', evidence: 'the rule is Go-only' }) }
    );

    expect(risk.sla).toBe('excluded');
    expect(risk.score).toBe(0);
  });

  it('reaches P0 only when a proof of exploitation exists', () => {
    const proven = findingRisk(
      { severity: 'critical', metadata: { risk: { exposure: 'internet', assetValue: 'production' } } },
      { reachability: fixedReachability({ state: 'exploitable', evidence: 'poc in tests/exploit.py' }) }
    );

    expect(proven.sla).toBe('P0');
    expect(proven.reachability).toMatchObject({ provenance: 'measured', source: 'proof' });
  });
});

describe('exposure from the deployment inventory', () => {
  const inventory = readDeploymentInventory;
  const COMPOSE = 'services:\n  api:\n    ports:\n      - "8080:8080"\n  jobs:\n    expose:\n      - "9000"\n';

  it('uses a descriptor when the finding names a deployed service', () => {
    const deployment = inventory(composeTree(COMPOSE));
    const risk = findingRisk(
      { severity: 'high', title: 'SSRF', metadata: { service: 'api' } },
      { deployment, reachability: fixedReachability({ state: 'reachable' }) }
    );

    expect(risk.exposure).toMatchObject({ value: 1.0, provenance: 'measured', source: 'deployment' });
    expect(risk.exposure.evidence).toContain('publishes host ports');
    expect(risk.sla).toBe('P1');
  });

  it('reads an internal service as internal, not as unknown', () => {
    const deployment = inventory(composeTree(COMPOSE));
    const risk = findingRisk(
      { severity: 'high', title: 'Weak hash', metadata: { service: 'jobs' } },
      { deployment, reachability: fixedReachability({ state: 'reachable' }) }
    );

    expect(risk.exposure).toMatchObject({ value: 0.4, provenance: 'measured' });
    expect(risk.sla).toBe('P2');
  });

  it('leaves exposure unknown when the finding names no service', () => {
    const deployment = inventory(composeTree(COMPOSE));
    const risk = findingRisk({ severity: 'high', title: 'Weak hash' }, { deployment });

    expect(risk.exposure.provenance).toBe('assumed');
  });

  it('leaves exposure unknown when the named service is not deployed', () => {
    const deployment = inventory(composeTree(COMPOSE));
    const risk = findingRisk({ severity: 'high', metadata: { service: 'billing' } }, { deployment });

    expect(risk.exposure.provenance).toBe('assumed');
  });

  it('never overrides a value the caller declared', () => {
    const deployment = inventory(composeTree(COMPOSE));
    const risk = findingRisk(
      { severity: 'high', metadata: { service: 'api', risk: { exposure: 'internal' } } },
      { deployment }
    );

    expect(risk.exposure).toMatchObject({ value: 0.4, source: 'deployment' });
  });
});
