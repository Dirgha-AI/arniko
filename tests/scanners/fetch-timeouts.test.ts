import { createServer } from 'node:http';
import type { Socket } from 'node:net';
import { describe, expect, it } from 'vitest';

async function hangingServer(): Promise<{ port: number; close: () => Promise<void> }> {
  const sockets = new Set<Socket>();
  const server = createServer(() => {
    // Intentionally never answers.
  });
  server.on('connection', (socket) => sockets.add(socket));
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  const { port } = server.address() as { port: number };
  return {
    port,
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((closed) => server.close(() => closed()));
    },
  };
}

const HANG = Symbol('hung');
const before = async <T>(promise: Promise<T>, ms = 1500): Promise<T | typeof HANG> =>
  Promise.race([promise, new Promise<typeof HANG>((resolve) => setTimeout(() => resolve(HANG), ms))]);

describe('fetch-based scanners bound their network calls', () => {
  it('Vigil scanPrompt aborts a hung endpoint', async () => {
    const server = await hangingServer();
    try {
      const { VigilScanner } = await import('../../src/scanners/vigil.js');
      const scanner = new VigilScanner({ endpoint: `http://127.0.0.1:${server.port}`, timeoutMs: 100 });
      const outcome = await before(scanner.scanPrompt('hello').catch((error: Error) => error));
      expect(outcome).not.toBe(HANG);
      expect(outcome).toBeInstanceOf(Error);
    } finally {
      await server.close();
    }
  });

  it('PurpleLlama treats a hung model endpoint as unanswered instead of blocking', async () => {
    const server = await hangingServer();
    try {
      const { PurpleLlamaScanner } = await import('../../src/scanners/purpleLlama.js');
      const scanner = new PurpleLlamaScanner({
        modelEndpoint: `http://127.0.0.1:${server.port}`,
        timeoutMs: 100,
        benchmarks: ['prompt_injection'],
      });
      const outcome = await before(
        scanner.run({ type: 'llm_endpoint', identifier: `http://127.0.0.1:${server.port}` }),
        3000
      );
      expect(outcome).not.toBe(HANG);
      if (outcome !== HANG) expect(outcome.status).toBe('skipped');
    } finally {
      await server.close();
    }
  });
});
