'use strict';

/**
 * A JSON-RPC client for the Language Server Protocol, over a child process.
 *
 * Written without `vscode-languageclient` on purpose. The client needs four
 * methods and one notification, and a dependency would put a second framing
 * implementation next to the server's for no gain. It imports nothing from
 * `vscode`, so `tests/lsp/e2e.test.ts` drives it against the real server with no
 * editor installed.
 *
 * See `editors/vscode/extension.js` for the wiring, and `docs/lsp.md` for what
 * the editor cannot see.
 */

const { spawn } = require('node:child_process');

/** One message, with its Content-Length header. */
function frame(message) {
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  return Buffer.concat([Buffer.from(`Content-Length: ${body.byteLength}\r\n\r\n`, 'ascii'), body]);
}

class LspConnection {
  /**
   * @param {object} options
   * @param {string} options.command
   * @param {string[]} [options.args]
   * @param {string} [options.cwd]
   * @param {Record<string, string>} [options.env]
   * @param {(line: string) => void} [options.log]
   */
  constructor(options) {
    this.options = options;
    this.buffer = Buffer.alloc(0);
    this.expected = null;
    this.nextId = 1;
    this.pending = new Map();
    this.notificationHandlers = [];
    this.stderr = '';
    this.child = null;
  }

  start() {
    const { command, args = [], cwd, env } = this.options;
    this.child = spawn(command, args, {
      cwd,
      env: { ...process.env, ...(env || {}) },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.child.stdout.on('data', (chunk) => this.receive(chunk));
    this.child.stderr.on('data', (chunk) => {
      this.stderr += chunk.toString('utf8');
      if (this.options.log) this.options.log(chunk.toString('utf8').trimEnd());
    });
    this.child.on('exit', (code, signal) => {
      const reason = `the Arniko language server exited (${signal || code})`;
      for (const [, entry] of this.pending) entry.reject(new Error(reason));
      this.pending.clear();
    });
    this.child.on('error', (error) => {
      for (const [, entry] of this.pending) entry.reject(error);
      this.pending.clear();
    });
    return this;
  }

  receive(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      if (this.expected === null) {
        const separator = this.buffer.indexOf('\r\n\r\n');
        if (separator === -1) return;
        const header = this.buffer.subarray(0, separator).toString('ascii');
        const match = /content-length:\s*(\d+)/i.exec(header);
        if (!match) {
          this.buffer = this.buffer.subarray(separator + 4);
          continue;
        }
        this.expected = Number(match[1]);
        this.buffer = this.buffer.subarray(separator + 4);
      }
      if (this.buffer.byteLength < this.expected) return;
      const body = this.buffer.subarray(0, this.expected).toString('utf8');
      this.buffer = this.buffer.subarray(this.expected);
      this.expected = null;
      let message;
      try {
        message = JSON.parse(body);
      } catch {
        continue;
      }
      this.dispatch(message);
    }
  }

  dispatch(message) {
    if (message.id !== undefined && message.id !== null && message.method === undefined) {
      const entry = this.pending.get(message.id);
      if (!entry) return;
      this.pending.delete(message.id);
      if (message.error) entry.reject(new Error(message.error.message));
      else entry.resolve(message.result);
      return;
    }
    if (typeof message.method === 'string') {
      for (const handler of this.notificationHandlers) handler(message.method, message.params || {});
    }
  }

  onNotification(handler) {
    this.notificationHandlers.push(handler);
    return this;
  }

  notify(method, params) {
    if (!this.child) throw new Error('the connection is not started');
    this.child.stdin.write(frame({ jsonrpc: '2.0', method, params }));
  }

  request(method, params) {
    if (!this.child) return Promise.reject(new Error('the connection is not started'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.child.stdin.write(frame({ jsonrpc: '2.0', id, method, params }));
    });
  }

  /** Answers a request the server sent, which this client does not expect. */
  stop() {
    if (!this.child) return;
    try {
      this.child.stdin.end();
    } catch {
      // A closed stdin is the outcome this wanted anyway.
    }
    this.child = null;
  }
}

module.exports = { LspConnection, frame };
