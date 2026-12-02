/**
 * A Snyk target is data, not command syntax.
 *
 * Snyk is a CLI adapter that used to build `snyk ... ${path}` strings and run
 * them through a shell. A container reference or an IaC path containing `;` or
 * `$()` was therefore a command. These tests interrupt at `spawnTool` and check
 * the argument vector the adapter would hand the operating system: the hostile
 * value is one element, and no shell option is set.
 */

import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ spawnTool: vi.fn() }));

vi.mock('../../src/scanners/toolProcess.js', () => ({ spawnTool: mocks.spawnTool }));

import { SnykScanner } from '../../src/scanners/snyk.js';

interface Call {
  command: string;
  args: string[];
  options: Record<string, unknown>;
}

function fakeChild(stdout: string, code = 0): EventEmitter & {
  stdout: PassThrough;
  stderr: PassThrough;
  kill: () => void;
} {
  const child = new EventEmitter() as EventEmitter & {
    stdout: PassThrough;
    stderr: PassThrough;
    kill: () => void;
  };
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = vi.fn();

  queueMicrotask(() => {
    child.stdout.write(stdout);
    child.stdout.end();
    child.stderr.end();
    child.emit('close', code);
  });
  return child;
}

function calls(): Call[] {
  return mocks.spawnTool.mock.calls.map(([command, args, options]) => ({
    command: command as string,
    args: args as string[],
    options: (options ?? {}) as Record<string, unknown>,
  }));
}

describe('the snyk adapter', () => {
  beforeEach(() => {
    mocks.spawnTool.mockReset();
  });

  it('passes a container reference with shell syntax as one argv entry', async () => {
    const hostile = 'app:latest; echo pwned $(touch /tmp/arniko-snyk)';
    mocks.spawnTool.mockImplementation((_command: string, args: string[]) =>
      args[0] === 'version'
        ? fakeChild('1.129.1\n')
        : fakeChild(JSON.stringify({ ok: true, vulnerabilities: [] })),
    );

    const scanner = new SnykScanner({});
    await (scanner as unknown as { scanContainer(path: string): Promise<unknown> }).scanContainer(hostile);

    const container = calls().find((call) => call.args[0] === 'container');
    expect(container?.command).toBe('snyk');
    expect(container?.args).toEqual(['container', 'test', hostile, '--json']);
    expect(container?.options.shell).toBeUndefined();
  });

  it('passes an IaC path as one argv entry and does not add an org option from it', async () => {
    const hostile = 'infra/$(touch /tmp/arniko-iac); echo x';
    mocks.spawnTool.mockImplementation((_command: string, args: string[]) =>
      args[0] === 'version'
        ? fakeChild('1.129.1\n')
        : fakeChild(JSON.stringify({ ok: true, vulnerabilities: [] })),
    );

    const scanner = new SnykScanner({});
    await (scanner as unknown as { scanIaC(path: string, type: string): Promise<unknown> }).scanIaC(
      hostile,
      'terraform',
    );

    const iac = calls().find((call) => call.args[0] === 'iac');
    expect(iac?.args).toEqual(['iac', 'test', hostile, '--json']);
    expect(iac?.options.shell).toBeUndefined();
  });

  it('keeps the org id a separate argument rather than appending it to a path', async () => {
    mocks.spawnTool.mockImplementation((_command: string, args: string[]) =>
      args[0] === 'version' ? fakeChild('1.129.1\n') : fakeChild('{"ok":true}'),
    );

    const scanner = new SnykScanner({ orgId: 'org-123' });
    await (scanner as unknown as { scanContainer(path: string): Promise<unknown> }).scanContainer('app:latest');

    const container = calls().find((call) => call.args[0] === 'container');
    expect(container?.args).toEqual(['container', 'test', 'app:latest', '--json', '--org=org-123']);
  });
});
