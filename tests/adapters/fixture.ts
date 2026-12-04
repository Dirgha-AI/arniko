/**
 * A fake `codex` on the child's PATH.
 *
 * The runner resolves binaries through the environment it is given, which is
 * what makes a fake CLI possible without a path override in the port. The shim
 * is a copy on POSIX and a `.cmd` launcher on Windows, because those are the two
 * shapes `src/scanners/toolProcess.ts` already knows how to start.
 */

import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
  const base = mkdtempSync(path.join(tmpdir(), 'arniko-agent-test-'));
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
