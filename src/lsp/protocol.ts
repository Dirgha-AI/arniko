/**
 * The Language Server Protocol's transport, and only its transport.
 *
 * LSP frames a JSON-RPC message as a header block and a body:
 *
 * ```
 * Content-Length: 92\r\n
 * Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n
 * \r\n
 * {"jsonrpc":"2.0","id":1,"method":"initialize","params":{...}}
 * ```
 *
 * The length is the byte length of the body in UTF-8, not its character count,
 * so a message with one non-ASCII character in it is longer than `String.length`
 * says. `frame` measures bytes. The reader accumulates chunks because a header
 * and its body arrive in any number of pieces, and two messages can arrive in one.
 *
 * The rest of the protocol is in `server.ts`. This file is hand-written for the
 * same reason `src/mcp/server.ts` is: the surface is six methods, and a
 * dependency for a hundred lines of framing would be a second parser to keep in
 * step. See `docs/decisions/0017-an-editor-shows-what-the-analysis-saw.md`.
 */

/** A parsed JSON-RPC message, in the shape both directions use. */
export interface RpcMessage {
  jsonrpc: '2.0';
  id?: number | string | null;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/** A message the reader could not use. It is reported, never dropped. */
export class FrameError extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(`the frame could not be read: ${reason}`);
    this.name = 'FrameError';
    this.reason = reason;
  }
}

const HEADER_LIMIT = 8 * 1024;
const BODY_LIMIT = 64 * 1024 * 1024;

/** One message, with its header block, ready for a transport. */
export function frame(message: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  const header = Buffer.from(`Content-Length: ${body.byteLength}\r\n\r\n`, 'ascii');
  return Buffer.concat([header, body]);
}

/**
 * Turns a byte stream into messages.
 *
 * `push` returns every message the chunk completed, in arrival order. A bad
 * header throws `FrameError`: a server that silently skipped a malformed frame
 * would leave the client waiting for a response that never comes, which reads
 * from the client's side exactly like a hung analysis.
 */
export class FrameReader {
  private buffer: Buffer = Buffer.alloc(0);
  private expected: number | null = null;

  push(chunk: Buffer): RpcMessage[] {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    const messages: RpcMessage[] = [];

    for (;;) {
      if (this.expected === null) {
        const separator = this.buffer.indexOf('\r\n\r\n');
        if (separator === -1) {
          if (this.buffer.byteLength > HEADER_LIMIT) {
            this.buffer = Buffer.alloc(0);
            throw new FrameError('the header block is longer than 8 KiB');
          }
          return messages;
        }
        const header = this.buffer.subarray(0, separator).toString('ascii');
        this.buffer = this.buffer.subarray(separator + 4);
        this.expected = contentLength(header);
        if (this.expected === 0) {
          // An empty body is a message with nothing to answer. It is legal
          // framing and an illegal message; the caller decides what to say.
          this.expected = null;
          throw new FrameError('Content-Length was 0, so the frame carries no message');
        }
      }

      if (this.buffer.byteLength < this.expected) return messages;

      const body = this.buffer.subarray(0, this.expected).toString('utf8');
      this.buffer = this.buffer.subarray(this.expected);
      this.expected = null;

      let parsed: unknown;
      try {
        parsed = JSON.parse(body);
      } catch {
        throw new FrameError(`the body is not JSON: ${body.slice(0, 120)}`);
      }
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new FrameError('the body is not a JSON-RPC object');
      }
      messages.push(parsed as RpcMessage);
    }
  }
}

function contentLength(header: string): number {
  for (const line of header.split('\r\n')) {
    const match = /^content-length:\s*(\d+)\s*$/i.exec(line.trim());
    if (match?.[1]) {
      const length = Number(match[1]);
      if (!Number.isInteger(length) || length < 0) {
        throw new FrameError(`Content-Length '${match[1]}' is not a byte count`);
      }
      if (length > BODY_LIMIT) throw new FrameError(`Content-Length ${length} is past the 64 MiB limit`);
      return length;
    }
  }
  throw new FrameError('the header block has no Content-Length');
}
