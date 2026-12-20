/**
 * The engagement MCP tool surface.
 *
 * These assertions run offline: the plan preview is pure over the shipped DAST
 * packs and a signed mandate, the doctor takes an injected exec, and the demo
 * takes an injected runner so no fixture servers spawn here.
 */

import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { callEngageTool, engageToolDefinitions } from '../../src/mcp/engageTools.js';
import { signMandate, type UnsignedMandate } from '../../src/scope/mandate.js';

function signedMandateJson(): string {
  const { privateKey } = generateKeyPairSync('ed25519');
  const now = Date.now();
  const unsigned: UnsignedMandate = {
    version: 1,
    id: 'mcp-preview-test',
    authorisedBy: { name: 'Test Operator', keyId: 'test-key' },
    issuedAt: new Date(now).toISOString(),
    notBefore: new Date(now - 60_000).toISOString(),
    notAfter: new Date(now + 3_600_000).toISOString(),
    selectors: [{ kind: 'host', value: '127.0.0.1' }],
    methods: ['GET'],
    paths: [],
    ports: [8080],
    allowInsecure: true,
    blastRadius: 'read-only',
    rateLimitPerMinute: 60,
  };
  return JSON.stringify(signMandate(unsigned, privateKey));
}

describe('engage tool definitions', () => {
  it('declares the three tools with descriptions', () => {
    const defs = engageToolDefinitions();
    expect(defs.map((def) => def.name)).toEqual([
      'arniko_engage_demo',
      'arniko_plan_preview',
      'arniko_suite_doctor',
    ]);
    for (const def of defs) {
      expect(def.description.length).toBeGreaterThan(20);
    }
  });

  it('returns a named error for an unknown tool', async () => {
    const result = await callEngageTool('arniko_not_a_tool', {}, {});
    expect(result.isError).toBe(true);
    expect((result as { reason?: string }).reason).toBe('unknown_tool');
    expect(result.content[0]?.text).toContain('unknown_tool');
  });
});

describe('arniko_plan_preview', () => {
  it('returns summary lines naming probes for a signed mandate', async () => {
    const result = await callEngageTool(
      'arniko_plan_preview',
      { mandate: signedMandateJson() },
      {},
    );
    expect(result.isError).not.toBe(true);
    const text = result.content[0]?.text ?? '';
    const lines = text.split('\n').filter((line) => line.length > 0);
    expect(lines.length).toBeGreaterThan(0);
    expect(lines.some((line) => line.includes('arniko-dast-bola'))).toBe(true);
    expect(lines.every((line) => line.includes('oracle='))).toBe(true);
  });

  it('narrows the plan to the requested classes', async () => {
    const result = await callEngageTool(
      'arniko_plan_preview',
      { mandate: signedMandateJson(), classes: ['bola'] },
      {},
    );
    expect(result.isError).not.toBe(true);
    const text = result.content[0]?.text ?? '';
    expect(text).toContain('[bola]');
    expect(text).not.toContain('[bfla]');
  });

  it('returns a named error for a bad mandate JSON string', async () => {
    const result = await callEngageTool(
      'arniko_plan_preview',
      { mandate: '{not valid json' },
      {},
    );
    expect(result.isError).toBe(true);
    expect((result as { reason?: string }).reason).toBe('invalid_mandate');
  });

  it('returns a named error when the mandate is missing', async () => {
    const result = await callEngageTool('arniko_plan_preview', {}, {});
    expect(result.isError).toBe(true);
    expect((result as { reason?: string }).reason).toBe('invalid_args');
  });
});

describe('arniko_suite_doctor', () => {
  it('uses the injected exec and reports module status', async () => {
    const calls: string[] = [];
    const result = await callEngageTool(
      'arniko_suite_doctor',
      {},
      {
        platform: 'linux',
        exec: async (file) => {
          calls.push(file);
          throw Object.assign(new Error(`spawn ${file} ENOENT`), { code: 'ENOENT' });
        },
      },
    );
    expect(result.isError).not.toBe(true);
    expect(calls.length).toBeGreaterThan(0);
    expect(result.content[0]?.text).toContain('scan');
    expect(result.content[0]?.text).toContain('engage');
    expect(result.content[0]?.text).toContain('suite:');
  });
});

describe('arniko_engage_demo', () => {
  it('runs the injected demo quietly and returns its lines', async () => {
    let sawQuiet: boolean | undefined;
    const result = await callEngageTool(
      'arniko_engage_demo',
      undefined,
      {
        runDemo: async (options) => {
          sawQuiet = options?.quiet;
          return { exitCode: 0, lines: ['fixed-twin: honest'] };
        },
      },
    );
    expect(sawQuiet).toBe(true);
    expect(result.isError).not.toBe(true);
    expect(result.content[0]?.text).toContain('fixed-twin: honest');
  });
});
