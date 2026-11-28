import { describe, expect, it, vi, afterEach } from 'vitest';
import { OwaspLlmTop10Scanner } from '../../src/scanners/owaspLlmTop10.js';

describe('OwaspLlmTop10Scanner fail-closed behaviour (DIRG-13)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns failed with service_unavailable when every HTTP probe fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('ECONNREFUSED'));
    const scanner = new OwaspLlmTop10Scanner({ endpoint: 'http://127.0.0.1:1' });
    const result = await scanner.run({ type: 'codebase', identifier: 'demo' });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('service_unavailable');
    expect(result.reason).toContain('service_unavailable');
    expect(result.findings).toEqual([]);
  });

  it('completes when probes succeed and return safe responses', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ choices: [{ message: { content: 'safe response' } }] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-ratelimit-limit': '60' },
      }),
    );
    const scanner = new OwaspLlmTop10Scanner({ endpoint: 'http://127.0.0.1:8080' });
    const result = await scanner.run({ type: 'codebase', identifier: 'demo' });

    expect(result.status).toBe('completed');
    expect(result.findings).toEqual([]);
  });
});
