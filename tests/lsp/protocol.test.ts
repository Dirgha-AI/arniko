/**
 * The transport: bytes in, messages out.
 *
 * Framing bugs are quiet. A body read short truncates a response into unparseable
 * JSON, and a body read long swallows the next message, so the client sees a
 * server that stopped answering. Both are asserted here rather than discovered in
 * an editor.
 */

import { describe, expect, it } from 'vitest';
import { FrameError, FrameReader, frame } from '../../src/lsp/protocol.js';

const body = (message: unknown): string => JSON.stringify(message);
const header = (length: number): string => `Content-Length: ${length}\r\n\r\n`;

describe('lsp framing', () => {
  it('writes the header in bytes, not characters', () => {
    const message = { jsonrpc: '2.0', method: 'notify', params: { text: 'é✓🎉' } };
    const bytes = frame(message);
    const separator = bytes.indexOf('\r\n\r\n');
    const declared = Number(/Content-Length:\s*(\d+)/.exec(bytes.subarray(0, separator).toString('ascii'))?.[1]);

    expect(declared).toBe(Buffer.byteLength(body(message), 'utf8'));
    // The character count is smaller than the byte count for these characters,
    // so a reader that used `String.length` would come up short here.
    expect(declared).toBeGreaterThan(body(message).length);
    expect(bytes.subarray(separator + 4).toString('utf8')).toBe(body(message));
  });

  it('reads a message split across chunks', () => {
    const reader = new FrameReader();
    const bytes = frame({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });

    expect(reader.push(bytes.subarray(0, 8))).toEqual([]);
    expect(reader.push(bytes.subarray(8, 30))).toEqual([]);
    const messages = reader.push(bytes.subarray(30));

    expect(messages).toHaveLength(1);
    expect(messages[0]?.method).toBe('initialize');
  });

  it('reads two messages that arrive in one chunk', () => {
    const reader = new FrameReader();
    const messages = reader.push(
      Buffer.concat([
        frame({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
        frame({ jsonrpc: '2.0', method: 'initialized' }),
      ]),
    );

    expect(messages.map((message) => message.method)).toEqual(['initialize', 'initialized']);
  });

  it('keeps the body whole when the two messages are not one write', () => {
    const reader = new FrameReader();
    const first = frame({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    const second = frame({ jsonrpc: '2.0', id: 2, method: 'shutdown' });

    expect(reader.push(first)).toHaveLength(1);
    expect(reader.push(second)).toHaveLength(1);
  });

  it('refuses a header with no Content-Length instead of waiting for it', () => {
    const reader = new FrameReader();
    expect(() => reader.push(Buffer.from('Content-Type: application/json\r\n\r\n{}'))).toThrow(FrameError);
  });

  it('refuses a body that is not JSON instead of dropping the frame', () => {
    const reader = new FrameReader();
    expect(() => reader.push(Buffer.from(`${header(2)}\r\nxx`, 'ascii'))).toThrow(FrameError);
  });

  it('refuses a frame that declares zero bytes', () => {
    const reader = new FrameReader();
    expect(() => reader.push(Buffer.from(`${header(0)}`, 'ascii'))).toThrow(/carries no message/);
  });
});
