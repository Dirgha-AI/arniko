/**
 * The transport contract: a request is only finished once its response has
 * left the process. `main()` exits as soon as `runStdioServer` resolves, so a
 * write still in flight at that moment reaches the client truncated.
 */

import { describe, expect, it } from 'vitest';
import { createMcpServer } from '../../src/mcp/server.js';

describe('mcp transport', () => {
  it('holds a request open until its response has been written', async () => {
    const writes: string[] = [];
    let release: (() => void) | undefined;
    const flushing = new Promise<void>((resolve) => {
      release = resolve;
    });

    const server = createMcpServer({
      write: async (message) => {
        writes.push(message);
        await flushing;
      },
    });

    let settled = false;
    const handled = server.handle('{"jsonrpc":"2.0","id":1,"method":"tools/list"}').then(() => {
      settled = true;
    });

    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(writes).toHaveLength(1);
    expect(settled).toBe(false);

    release?.();
    await handled;
    expect(settled).toBe(true);
  });

  it('answers a notification with nothing at all', async () => {
    const writes: string[] = [];
    const server = createMcpServer({ write: (message) => void writes.push(message) });

    await server.handle('{"jsonrpc":"2.0","method":"notifications/initialized"}');
    await server.handle('');

    expect(writes).toEqual([]);
  });
});
