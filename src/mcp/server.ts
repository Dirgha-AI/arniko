/**
 * MCP server over stdio: JSON-RPC 2.0, one JSON message per line.
 *
 * stdout carries protocol messages and nothing else. Every log line, warning
 * and progress message goes to stderr, because a single stray banner makes the
 * client fail to parse the stream. `src/cli.ts` therefore hands this module a
 * writer for its own stdout handle and points `process.stdout.write` at stderr
 * before loading it, so anything printed further down — including by a scanner
 * adapter — cannot corrupt the channel.
 */

import { createInterface } from 'node:readline';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { TOOLS, callTool, createToolContext, ToolInputError, type ToolContext } from './tools.js';

export const SERVER_NAME = 'arniko';

/** Newest first: the client's own version is echoed when it is one of these. */
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

const RPC = {
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
} as const;

type JsonRpcId = string | number | null;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: JsonRpcId;
  method?: string;
  params?: Record<string, unknown>;
}

interface JsonRpcErrorObject {
  code: number;
  message: string;
}

export interface McpServerDeps {
  /**
   * Receives one complete JSON-RPC message, without the trailing newline.
   *
   * The promise resolves once the message has left the process, which is what
   * lets `runStdioServer` wait for stdout to drain before the CLI exits: a
   * response fired at a pipe that no longer has room is queued, and an exit
   * taken too early truncates it.
   */
  write: (message: string) => void | Promise<void>;
  log?: (message: string) => void;
}

export interface McpServer {
  handle: (line: string) => Promise<void>;
}

function serverVersion(): string {
  try {
    // dist/mcp/server.js and src/mcp/server.ts both sit two levels under the manifest.
    const manifest = fileURLToPath(new URL('../../package.json', import.meta.url));
    return JSON.parse(readFileSync(manifest, 'utf8')).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

function errorResponse(id: JsonRpcId, error: JsonRpcErrorObject): string {
  return JSON.stringify({ jsonrpc: '2.0', id, error });
}

function resultResponse(id: JsonRpcId, result: unknown): string {
  return JSON.stringify({ jsonrpc: '2.0', id, result });
}

export function createMcpServer(deps: McpServerDeps, ctx: ToolContext = createToolContext()): McpServer {
  const log = deps.log ?? (() => {});
  const version = serverVersion();

  function emit(payload: string): Promise<void> {
    return Promise.resolve(deps.write(payload));
  }

  function negotiate(requested: unknown): string {
    return typeof requested === 'string' && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : SUPPORTED_PROTOCOL_VERSIONS[0] as string;
  }

  async function dispatch(method: string, params: Record<string, unknown>): Promise<unknown> {
    switch (method) {
      case 'initialize':
        return {
          protocolVersion: negotiate(params['protocolVersion']),
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVER_NAME, version },
          instructions:
            'Arniko security scanner. arniko_scan_path runs the scanners against a path; a scanner reported as skipped did not run, so its silence is not a clean result.',
        };
      case 'ping':
        return {};
      case 'tools/list':
        return { tools: TOOLS };
      case 'tools/call': {
        const name = params['name'];
        if (typeof name !== 'string') throw new ToolInputError("'name' must be a string");
        const args = params['arguments'] ?? {};
        if (typeof args !== 'object' || args === null || Array.isArray(args)) {
          throw new ToolInputError("'arguments' must be an object");
        }
        return callTool(name, args as Record<string, unknown>, ctx);
      }
      default:
        throw new MethodNotFoundError(method);
    }
  }

  async function handle(line: string): Promise<void> {
    if (line.trim().length === 0) return;

    let request: JsonRpcRequest;
    try {
      request = JSON.parse(line) as JsonRpcRequest;
    } catch {
      await emit(errorResponse(null, { code: RPC.parseError, message: 'Parse error: the line is not JSON' }));
      return;
    }

    if (typeof request !== 'object' || request === null || typeof request.method !== 'string') {
      const id = typeof request === 'object' && request !== null ? request.id ?? null : null;
      await emit(errorResponse(id, { code: RPC.invalidRequest, message: 'Invalid request: no method' }));
      return;
    }

    // A notification is answered by nothing at all, not even an error.
    if (request.id === undefined || request.id === null) return;

    const id = request.id as JsonRpcId;
    try {
      const result = await dispatch(request.method, request.params ?? {});
      await emit(resultResponse(id, result));
    } catch (error) {
      if (error instanceof MethodNotFoundError) {
        await emit(errorResponse(id, { code: RPC.methodNotFound, message: `Method not found: ${error.method}` }));
      } else if (error instanceof ToolInputError) {
        await emit(errorResponse(id, { code: RPC.invalidParams, message: error.message }));
      } else {
        const message = error instanceof Error ? error.message : String(error);
        log(`internal error in ${request.method}: ${message}`);
        await emit(errorResponse(id, { code: RPC.internalError, message }));
      }
    }
  }

  return { handle };
}

class MethodNotFoundError extends Error {
  constructor(readonly method: string) {
    super(`Method not found: ${method}`);
  }
}

/**
 * Serves MCP on stdin/stdout until the client closes stdin.
 *
 * Every in-flight request, including its write, is awaited before this
 * resolves: the caller exits the process immediately afterwards, and a write
 * still queued at that moment would reach the client truncated.
 *
 * @param write sends one protocol message on the real stdout handle.
 * @returns the process exit code.
 */
export async function runStdioServer(deps: McpServerDeps): Promise<number> {
  const log = deps.log ?? ((message: string) => process.stderr.write(`${message}\n`));
  const server = createMcpServer({ write: deps.write, log });
  const inFlight = new Set<Promise<void>>();

  const reader = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  for await (const line of reader) {
    const task = server
      .handle(line)
      .catch((error: unknown) => log(`request failed: ${error instanceof Error ? error.message : String(error)}`))
      .finally(() => inFlight.delete(task));
    inFlight.add(task);
  }
  await Promise.allSettled([...inFlight]);
  return 0;
}
