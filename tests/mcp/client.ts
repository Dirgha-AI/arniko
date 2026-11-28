/**
 * A small MCP client: spawns `arniko mcp` and speaks JSON-RPC 2.0 to it over
 * stdin/stdout, exactly as a harness does. It keeps every line that arrived on
 * stdout so a test can assert the channel carried protocol messages and
 * nothing else.
 */

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

export interface RpcFailure {
  code: number;
  message: string;
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: RpcFailure | Error) => void;
  timer: NodeJS.Timeout;
}

export class McpClient {
  /** Every line received on stdout, in arrival order. */
  readonly lines: string[] = [];
  /** Lines that were not JSON: the assertion that stdout stayed clean. */
  readonly notJson: string[] = [];
  /** Everything the server wrote to stderr. */
  stderr = '';
  readonly child: ChildProcessWithoutNullStreams;

  private buffer = '';
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private readonly exited: Promise<number | null>;

  private constructor(child: ChildProcessWithoutNullStreams) {
    this.child = child;
    this.exited = new Promise((resolve) => child.once('exit', (code) => resolve(code)));
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => this.receive(chunk));
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk: string) => {
      this.stderr += chunk;
    });
  }

  /** Starts the server the way a user does: `arniko mcp`. */
  static start(): McpClient {
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', 'mcp'], {
      cwd: REPO_ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return new McpClient(child);
  }

  private receive(chunk: string): void {
    this.buffer += chunk;
    const lines = this.buffer.split('\n');
    this.buffer = lines.pop() ?? '';
    for (const line of lines) {
      if (line.trim().length === 0) continue;
      this.lines.push(line);
      let message: Record<string, unknown>;
      try {
        message = JSON.parse(line) as Record<string, unknown>;
      } catch {
        this.notJson.push(line);
        continue;
      }
      const id = message['id'];
      if (typeof id !== 'number') continue;
      const waiter = this.pending.get(id);
      if (!waiter) continue;
      this.pending.delete(id);
      clearTimeout(waiter.timer);
      if (message['error']) waiter.reject(message['error'] as RpcFailure);
      else waiter.resolve(message['result']);
    }
  }

  private send(message: Record<string, unknown>): void {
    this.child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  /** Sends a notification: no id, so the server must answer nothing. */
  notify(method: string, params: Record<string, unknown> = {}): void {
    this.send({ jsonrpc: '2.0', method, params });
  }

  /** Sends a request and resolves its result, or rejects with the JSON-RPC error. */
  request<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`no response to ${method} within 60s`));
      }, 60_000);
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
        timer,
      });
      this.send({ jsonrpc: '2.0', id, method, params });
    });
  }

  /** The MCP handshake, as a client performs it. */
  async initialize(): Promise<Record<string, unknown>> {
    const result = await this.request<Record<string, unknown>>('initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'arniko-mcp-test', version: '1.0.0' },
    });
    this.notify('notifications/initialized');
    return result;
  }

  /** Ends stdin at once, as a client that quits mid-request does. */
  endInput(): void {
    this.child.stdin.end();
  }

  async close(): Promise<number | null> {
    this.child.stdin.end();
    const code = await this.exited;
    return code;
  }
}
