/**
 * `arniko lsp` as an editor starts it: the built binary, the real client in
 * `editors/vscode/lspClient.js`, and a real scan over a fixture workspace.
 *
 * Three cases, and the second and third are the point of the file. The first
 * proves a finding reaches an editor with its state attached. The second proves a
 * scan that never ran arrives as an error on the open file. The third proves a
 * scan that ran with every scanner missing also arrives as an error, with the
 * denominator that says so. A server that published nothing in either of the last
 * two would show an empty panel, and an empty panel in an editor means "no
 * problems".
 *
 * `pnpm build` must run before this file, because it starts `dist/cli.js`.
 */

import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const fixture = join(repoRoot, 'tests', 'fixtures', 'lsp-workspace');

interface Connection {
  request: (method: string, params: unknown) => Promise<unknown>;
  notify: (method: string, params: unknown) => void;
  onNotification: (handler: (method: string, params: Record<string, unknown>) => void) => void;
  stop: () => void;
}

interface LspClientModule {
  LspConnection: new (options: Record<string, unknown>) => Connection & { start: () => Connection };
}

/** The client the extension ships, loaded as an editor loads it. */
async function loadClient(): Promise<LspClientModule> {
  return (await import(join(repoRoot, 'editors', 'vscode', 'lspClient.js'))) as unknown as LspClientModule;
}

interface Diagnostic {
  code: string;
  severity: number;
  message: string;
  range: { start: { line: number; character: number } };
}

interface Session {
  diagnostics: (suffix: string) => Diagnostic[];
  publishCount: (suffix?: string) => number;
  stop: () => void;
}

function waitFor(check: () => boolean, label: string, timeoutMs = 90_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const tick = (): void => {
      if (check()) {
        resolve();
        return;
      }
      if (Date.now() > deadline) {
        reject(new Error(`timed out waiting for ${label}`));
        return;
      }
      setTimeout(tick, 50);
    };
    tick();
  });
}

async function startSession(
  options: {
    root: string;
    env: Record<string, string>;
    initializationOptions?: Record<string, unknown>;
    /** The file the editor has open. Diagnostics for a failure need one. */
    openFile: string;
  },
): Promise<Session> {
  const { LspConnection } = await loadClient();
  const received: Array<{ method: string; params: Record<string, unknown> }> = [];
  const connection = new LspConnection({
    command: process.execPath,
    args: [cli, 'lsp'],
    cwd: options.root,
    env: { ARNIKO_LOG_LEVEL: 'error', ARNIKO_DATABASE_URL: '', DATABASE_URL: '', PATH: '', ...options.env },
    log: () => {},
  }).start();
  connection.onNotification((method, params) => received.push({ method, params }));

  await connection.request('initialize', {
    processId: null,
    rootUri: `file://${options.root}`,
    capabilities: {},
    initializationOptions: options.initializationOptions ?? {},
  });
  connection.notify('initialized', {});
  connection.notify('textDocument/didOpen', {
    textDocument: { uri: `file://${options.openFile}`, version: 1, languageId: 'plaintext' },
  });

  const publishes = (suffix?: string): Array<{ params: Record<string, unknown> }> =>
    received.filter(
      (entry) =>
        entry.method === 'textDocument/publishDiagnostics' &&
        (suffix === undefined || String(entry.params['uri']).endsWith(suffix)),
    );

  return {
    stop: () => connection.stop(),
    diagnostics: (suffix) => {
      const matches = publishes(suffix);
      const last = matches[matches.length - 1];
      return ((last?.params['diagnostics'] as Diagnostic[]) ?? []);
    },
    publishCount: (suffix) => publishes(suffix).length,
  };
}

let workspace: string;

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The editor tests run the shipped binary; run \`pnpm build\` first.`);
  }
  workspace = mkdtempSync(join(tmpdir(), 'arniko-lsp-e2e-'));
  cpSync(fixture, workspace, { recursive: true });
  // The credential is assembled here so the repository holds no key. Both halves
  // are what the scanner's own rule matches: AKIA and sixteen characters, with a
  // forty-character secret on the next line.
  const keyId = ['AKIA', 'QYLPMN5HH3OZ7K6A'].join('');
  const secret = ['vJ9kQ2mX7pLr4TsW8', 'yBn6HcD3fGa1ZeU0iRo5PqK'].join('');
  writeFileSync(
    join(workspace, 'app', 'credentials.env'),
    `AWS_ACCESS_KEY_ID=${keyId}\nAWS_SECRET_ACCESS_KEY=${secret}\n`,
    'utf8',
  );
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

describe('a finding reaches the editor', () => {
  it('publishes it on its line, with the state and the confidence', async () => {
    const session = await startSession({
      root: workspace,
      env: {},
      // One scanner, which needs no external binary, so this case does not depend
      // on what the runner has installed.
      initializationOptions: { args: ['--tools', 'arniko-secrets'] },
      openFile: join(workspace, 'app', 'credentials.env'),
    });
    try {
      await waitFor(() => session.publishCount('/app/credentials.env') > 0, 'the first publish');

      await waitFor(
        () => session.diagnostics('/app/credentials.env').some((diagnostic) => diagnostic.code === 'arniko/finding'),
        'a finding diagnostic',
      );

      const finding = session.diagnostics('/app/credentials.env').find((diagnostic) => diagnostic.code === 'arniko/finding');
      expect(finding?.range.start.line).toBe(0);
      expect(finding?.message).toMatch(/\b(Exploitable|Reachable|Present|Unreachable|Not applicable|Unknown)\b/);
      expect(finding?.message).toContain('confidence');
      expect(finding?.severity).toBeLessThanOrEqual(2);
    } finally {
      session.stop();
    }
  }, 120_000);
});

describe('a scan that could not run', () => {
  it('reports the failure as an error on the open file, never as an empty result', async () => {
    const session = await startSession({
      root: workspace,
      env: {},
      // A command that does not exist. `arniko scan` never starts, so no document
      // is written, and the editor must say that rather than draw nothing.
      initializationOptions: { command: [join(workspace, 'no-such-arniko')] },
      openFile: join(workspace, 'app', 'credentials.env'),
    });
    try {
      await waitFor(
        () => session.diagnostics('/app/credentials.env').some((diagnostic) => diagnostic.code === 'arniko/analysis-failed'),
        'the failure diagnostic',
      );
      const failure = session.diagnostics('/app/credentials.env').find(
        (diagnostic) => diagnostic.code === 'arniko/analysis-failed',
      );

      expect(failure?.severity).toBe(1);
      expect(failure?.message).toContain('Silence here is not a result');
      expect(failure?.message).toContain('not on this machine');
    } finally {
      session.stop();
    }
  }, 120_000);

  it('reports a run where no scanner completed, with the denominator', async () => {
    // `PATH` is empty in the server's environment, so every external scanner is
    // missing. The CLI still writes a document, with `scan.status: failed`.
    const session = await startSession({
      root: workspace,
      env: { PATH: '' },
      initializationOptions: { args: ['--tools', 'opengrep'] },
      openFile: join(workspace, 'app', 'credentials.env'),
    });
    try {
      await waitFor(
        () => session.diagnostics('/app/credentials.env').some((diagnostic) => diagnostic.code === 'arniko/coverage'),
        'the coverage diagnostic',
      );
      const banner = session.diagnostics('/app/credentials.env').find(
        (diagnostic) => diagnostic.code === 'arniko/coverage',
      );

      expect(banner?.severity).toBe(1);
      expect(banner?.message).toContain('0 of 1 scanners completed');
      expect(banner?.message).toContain('opengrep');
      expect(banner?.message).toContain('silence here is not a result');
      // No finding diagnostic, and that is the case a viewer must not read as
      // "nothing found": the banner above is what says why.
      expect(session.diagnostics('/app/credentials.env').some((diagnostic) => diagnostic.code === 'arniko/finding')).toBe(false);
    } finally {
      session.stop();
    }
  }, 120_000);
});

describe('the CLI surface', () => {
  it('answers --help with the command named', () => {
    const help = spawnSync(process.execPath, [cli, '--help'], { encoding: 'utf8' });

    expect(help.stdout).toContain('lsp');
    expect(help.stdout).toContain('editor diagnostics');
  });

  it('keeps stdout to protocol frames, so a client parses every byte', async () => {
    const child = spawn(process.execPath, [cli, 'lsp'], { cwd: workspace, env: { ...process.env, ARNIKO_LOG_LEVEL: 'error' } });
    let stdout = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { processId: null, rootUri: `file://${workspace}`, capabilities: {} } });
    child.stdin.write(`Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n${body}`);
    await new Promise((resolve) => setTimeout(resolve, 800));
    child.stdin.end();
    await new Promise((resolve) => child.on('close', resolve));

    expect(stdout.startsWith('Content-Length: ')).toBe(true);
    const [, ...rest] = stdout.split('Content-Length: ');
    for (const frame of rest) {
      const separator = frame.indexOf('\r\n\r\n');
      expect(separator).toBeGreaterThan(0);
      const parsed = JSON.parse(frame.slice(separator + 4));
      expect(parsed.jsonrpc).toBe('2.0');
    }
  }, 60_000);
});
