/**
 * The deterministic planner: shipped packs plus a mandate become a plan.
 *
 * The plan is data and it is stable. Every probe in every shipped pack is a
 * step; a class filter narrows it; a base URL makes request paths absolute;
 * the same input yields the same plan twice; and the summary names the oracle
 * and the method a reviewer needs to see.
 */

import { describe, expect, it } from 'vitest';
import { shippedDastPacks } from '../../src/dast/load.js';
import { planFromPacks, planSummary } from '../../src/engage/planner.js';
import type { Mandate } from '../../src/scope/types.js';

const mandate: Mandate = {
  version: 1,
  id: 'mandate-planner',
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

describe('planFromPacks', () => {
  it('includes a step for every probe of every shipped pack by default', () => {
    const packs = shippedDastPacks();
    const plan = planFromPacks({ id: 'eng-default', mandate });

    const expected = packs.flatMap((pack) => pack.probes.map((probe) => `${pack.id}:${probe.id}`));
    expect(plan.version).toBe(1);
    expect(plan.id).toBe('eng-default');
    expect(plan.mandate).toBe(mandate);
    expect(plan.steps.map((step) => step.id)).toEqual(expected);
    expect(plan.steps).toHaveLength(expected.length);
    for (const step of plan.steps) {
      const pack = packs.find((candidate) => step.id.startsWith(`${candidate.id}:`));
      expect(pack).toBeDefined();
      expect(step.class).toBe(pack!.class);
      expect(step.probe.class).toBe(pack!.class);
    }
  });

  it("keeps only bola steps when classes is ['bola']", () => {
    const plan = planFromPacks({ id: 'eng-bola', mandate, classes: ['bola'] });
    expect(plan.steps.length).toBeGreaterThan(0);
    expect(plan.steps.every((step) => step.class === 'bola')).toBe(true);
    expect(plan.steps.some((step) => step.id.startsWith('arniko-dast-bola:'))).toBe(true);
  });

  it('applies an absolute baseUrl to probe request paths', () => {
    const baseUrl = 'https://api.example.com';
    const plan = planFromPacks({ id: 'eng-abs', mandate, baseUrl });
    expect(plan.steps.length).toBeGreaterThan(0);
    for (const step of plan.steps) {
      expect(step.probe.request.path.startsWith(`${baseUrl}/`)).toBe(true);
      expect(() => new URL(step.probe.request.path)).not.toThrow();
      if (step.probe.comparison !== undefined) {
        expect(step.probe.comparison.path.startsWith(`${baseUrl}/`)).toBe(true);
      }
    }
    const bola = plan.steps.find((step) => step.id === 'arniko-dast-bola:cross-tenant-user-read');
    expect(bola?.probe.request.path).toBe('https://api.example.com/api/users/u2');
  });

  it('leaves probe paths relative when no baseUrl is given', () => {
    const plan = planFromPacks({ id: 'eng-rel', mandate, classes: ['bola'] });
    for (const step of plan.steps) {
      expect(step.probe.request.path.startsWith('/')).toBe(true);
    }
  });

  it('is deterministic: the same input yields the same plan twice', () => {
    const input = { id: 'eng-det', mandate, classes: ['bola', 'open-redirect'] as const };
    const first = planFromPacks(input);
    const second = planFromPacks(input);
    expect(second).toEqual(first);
    expect(second).not.toBe(first);
  });
});

describe('planSummary', () => {
  it('emits one line per step naming oracle and method', () => {
    const plan = planFromPacks({ id: 'eng-summary', mandate, classes: ['bola'] });
    const lines = planSummary(plan);
    expect(lines).toHaveLength(plan.steps.length);
    for (let index = 0; index < plan.steps.length; index += 1) {
      const step = plan.steps[index]!;
      const line = lines[index]!;
      expect(line).toContain(step.id);
      expect(line).toContain(step.class);
      expect(line).toContain(step.probe.oracle);
      expect(line).toContain(step.probe.request.method);
      expect(line).toContain(step.probe.request.path);
    }
  });
});
