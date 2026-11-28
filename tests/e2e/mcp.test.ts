/**
 * The MCP server: a real handshake over stdio, the tool list a client reads, and
 * one tool call that has to answer from the real scanners.
 */
import { spawn } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { CLI, DIST_BUILT, copyFixture, hasBinary } from './helpers.js';

interface JsonRpcResponse {
  id?: number;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

/** Writes the given requests, then resolves with the parsed responses in order. */
function driveMcp(requests: string[], timeoutMs = 120_000): Promise<JsonRpcResponse[]> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'mcp'], { stdio: ['pipe', 'pipe', 'pipe'] });
    const responses: JsonRpcResponse[] = [];
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`mcp server did not answer in ${timeoutMs}ms; stdout so far: ${stdout.slice(0, 2000)}; stderr: ${stderr.slice(-1000)}`));
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
      const lines = stdout.split('\n');
      stdout = lines.pop() ?? '';
      for (const line of lines) {
        if (!line.trim()) continue;
        responses.push(JSON.parse(line) as JsonRpcResponse);
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('error', reject);

    for (const request of requests) child.stdin.write(`${request}\n`);
    child.stdin.end();

    child.on('close', () => {
      clearTimeout(timer);
      if (responses.length === 0) {
        reject(new Error(`mcp server answered nothing; stderr: ${stderr.slice(-1200)}`));
        return;
      }
      resolve(responses);
    });
  });
}

describe.skipIf(!DIST_BUILT)('arniko mcp', () => {
  it('completes a handshake and lists the tools a harness can call', async () => {
    const responses = await driveMcp([
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } },
      }),
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    ]);

    const initialize = responses.find((response) => response.id === 1);
    expect(initialize?.error, `initialize failed: ${JSON.stringify(initialize?.error)}`).toBeUndefined();
    expect(initialize?.result?.['serverInfo']).toMatchObject({ name: 'arniko' });
    expect(initialize?.result?.['protocolVersion']).toBe('2024-11-05');

    const list = responses.find((response) => response.id === 2);
    const tools = (list?.result?.['tools'] ?? []) as Array<{ name: string; inputSchema?: unknown }>;
    const names = tools.map((tool) => tool.name);
    expect(names).toEqual(expect.arrayContaining(['arniko_scan_path', 'arniko_get_scan', 'arniko_scan_findings', 'arniko_shield_check']));
    for (const tool of tools) {
      expect(tool.inputSchema, `${tool.name} has no input schema`).toBeDefined();
    }
  }, 180_000);

  it.skipIf(!hasBinary('betterleaks'))(
    'runs a scan through the tool call and returns the planted key as a finding',
    async () => {
      const fixture = copyFixture('secrets');
      try {
        const responses = await driveMcp(
          [
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              method: 'initialize',
              params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } },
            }),
            JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
            JSON.stringify({
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/call',
              params: { name: 'arniko_scan_path', arguments: { path: fixture.path, tools: ['betterleaks'] } },
            }),
          ],
          240_000,
        );

        const call = responses.find((response) => response.id === 2);
        expect(call?.error, `tools/call failed: ${JSON.stringify(call?.error)}`).toBeUndefined();
        const payload = JSON.stringify(call?.result ?? {});
        expect(payload, 'the tool result does not name the scanned file').toContain('config.ts');
        expect(payload, 'the scan tool call reported no finding and no scanner report').toMatch(/secret|finding|leak/i);
      } finally {
        fixture.cleanup();
      }
    },
    300_000,
  );
});
