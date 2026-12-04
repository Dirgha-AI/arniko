import { describe, expect, it } from 'vitest';
import { parseCodexStream } from '../../src/adapters/codex.js';

function lines(...events: unknown[]): string {
  return events.map((event) => JSON.stringify(event)).join('\n');
}

describe('the Codex stream reader', () => {
  it('takes the last agent message as the answer', () => {
    const output = parseCodexStream(
      lines(
        { type: 'thread.started' },
        { type: 'item.completed', item: { type: 'agent_message', text: 'first' } },
        { type: 'item.completed', item: { type: 'agent_message', text: 'second' } },
        { type: 'turn.completed' }
      )
    );
    expect(output.finalMessage).toBe('second');
    expect(output.failure).toBeNull();
  });

  it('reports the agent own failed turn even though the exit code was zero', () => {
    const output = parseCodexStream(
      lines({ type: 'turn.started' }, { type: 'turn.failed', error: { message: 'quota exhausted' } })
    );
    expect(output.failure).toEqual({ kind: 'internal', reason: 'codex reported turn.failed: quota exhausted' });
  });

  it('treats an error event as the run failure', () => {
    const output = parseCodexStream(lines({ type: 'error', message: 'stream interrupted' }, { type: 'turn.completed' }));
    expect(output.failure?.reason).toContain('stream interrupted');
  });

  it('names a failure event that carries no message', () => {
    const output = parseCodexStream(lines({ type: 'turn.failed' }));
    expect(output.failure?.reason).toBe('codex reported turn.failed with no message');
  });

  it('refuses a stream that ends without a completed turn', () => {
    expect(() => parseCodexStream(lines({ type: 'turn.started' }))).toThrow(
      'the stream ended without a turn.completed event'
    );
  });

  it('refuses an empty stream', () => {
    expect(() => parseCodexStream('\n\n')).toThrow('the stream carried no events');
  });

  it('refuses a line that is not JSON', () => {
    expect(() => parseCodexStream('not json\n')).toThrow('line 1 is not JSON');
  });

  it('refuses JSON that is not an event', () => {
    expect(() => parseCodexStream('[]\n')).toThrow('line 1 is JSON but not a Codex event');
    expect(() => parseCodexStream('{"event":"turn.completed"}\n')).toThrow(
      'line 1 is JSON but not a Codex event'
    );
  });

  it('refuses an agent message with no text', () => {
    expect(() =>
      parseCodexStream(lines({ type: 'item.completed', item: { type: 'agent_message' } }))
    ).toThrow('agent_message item with no text');
  });

  it('refuses a completed item with no item', () => {
    expect(() => parseCodexStream(lines({ type: 'item.completed' }))).toThrow(
      'item.completed event with no item'
    );
  });

  it('ignores blank lines between events', () => {
    const output = parseCodexStream(
      `\n${lines(
        { type: 'item.completed', item: { type: 'agent_message', text: 'answer' } },
        { type: 'turn.completed' }
      )}\n\n`
    );
    expect(output.finalMessage).toBe('answer');
  });
});
