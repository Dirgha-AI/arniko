/**
 * A fake `codex` on the child's PATH.
 *
 * The runner resolves binaries through the environment it is given, which is
 * what makes a fake CLI possible without a path override in the port. The shim
 * is a copy on POSIX and a `.cmd` launcher on Windows, because those are the two
 * shapes `src/scanners/toolProcess.ts` already knows how to start.
 */

import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { collect, probeSandboxSync } from '../../src/adapters/sandbox.js';
import type { AgentSandbox, SandboxAvailability } from '../../src/adapters/types.js';

const FIXTURE = fileURLToPath(new URL('../fixtures/agent-adapters/fake-codex.mjs', import.meta.url));

export interface FakeAgent {
  base: string;
  root: string;
  workspace: string;
  scratchRoot: string;
  capture: string;
  marker: string;
  env: NodeJS.ProcessEnv;
  cleanup: () => void;
}

export function installFakeAgent(scenario = 'ok'): FakeAgent {
  // The sandbox replaces /tmp with a fresh tmpfs, so a fake binary placed under
  // the system temp directory is invisible to a real run. On Linux the fixture
  // lives in /var/tmp instead, where the read-only host mount still reaches it.
  const baseRoot = process.platform === 'linux' && existsSync('/var/tmp') ? '/var/tmp' : tmpdir();
  const base = mkdtempSync(path.join(baseRoot, 'arniko-agent-test-'));
  const bin = path.join(base, 'bin');
  const root = path.join(base, 'root');
  const workspace = path.join(root, 'repo');
  const scratchRoot = path.join(base, 'scratch');
  mkdirSync(bin, { recursive: true });
  mkdirSync(workspace, { recursive: true });

  if (process.platform === 'win32') {
    const script = path.join(bin, 'fake-codex.mjs');
    copyFileSync(FIXTURE, script);
    writeFileSync(path.join(bin, 'codex.cmd'), '@echo off\r\nnode "%~dp0fake-codex.mjs" %*\r\n');
  } else {
    const shim = path.join(bin, 'codex');
    copyFileSync(FIXTURE, shim);
    chmodSync(shim, 0o755);
  }

  const capture = path.join(base, 'capture.jsonl');
  const marker = path.join(base, 'marker.txt');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
    ARNIKO_FAKE_AGENT_SCENARIO: scenario,
    ARNIKO_FAKE_AGENT_CAPTURE: capture,
    ARNIKO_FAKE_AGENT_MARKER: marker,
  };

  return {
    base,
    root,
    workspace,
    scratchRoot,
    capture,
    marker,
    env,
    cleanup: () => rmSync(base, { recursive: true, force: true }),
  };
}

/** The argv arrays the fake binary saw, in invocation order. */
export function capturedArgs(capture: string): string[][] {
  const text = readText(capture);
  return text
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => {
      const parsed = JSON.parse(line) as { args?: unknown };
      return Array.isArray(parsed.args) ? parsed.args.map(String) : [];
    });
}

function readText(file: string): string {
  try {
    return readFileSync(file, 'utf8');
  } catch {
    return '';
  }
}

/**
 * A sandbox double for the runner's own tests.
 *
 * It is the host, deliberately: the runner's job is what it does with a process
 * outcome, and those paths must be testable on a host with no namespaces. The
 * real backend is proven separately by `sandbox.linux.test.ts`, which uses
 * bubblewrap and says so when the host cannot run it.
 */
export function hostSandbox(): AgentSandbox {
  return {
    backend: 'test-host',
    async available(): Promise<SandboxAvailability> {
      return { ok: true, backend: 'test-host', limits: { cpu: true, memory: true } };
    },
    execute(request) {
      return collect(request.command, request.args, {
        cwd: request.workspace ?? undefined,
        env: request.env,
        stdin: request.stdin,
        timeoutMs: request.timeoutMs,
        maxOutputBytes: request.maxOutputBytes,
      }).then((shape) => {
        // On the host the agent itself is the spawned process, so a missing
        // binary surfaces as a spawn error. The real sandbox spawns bwrap and
        // reports a missing agent on stderr instead; make the double say the
        // same thing so the runner's "binary missing" path is exercised.
        if (shape.spawnError && /ENOENT|not found/i.test(shape.spawnError)) {
          return {
            ...shape,
            spawnError: undefined,
            exitCode: 127,
            stderr: `${request.command}: no such file or directory\n`,
          };
        }
        return shape;
      });
    },
  };
}

/** Whether this host can start the real sandbox, probed once per test process. */
let sandboxProbe: SandboxAvailability | undefined;
export function sandboxUsable(): SandboxAvailability {
  sandboxProbe ??= probeSandboxSync();
  return sandboxProbe;
}
