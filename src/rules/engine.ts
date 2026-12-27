/**
 * Running the rules engine over a pack's fixtures, and telling the three ways
 * it can fail to produce an answer apart from an answer of "no findings".
 *
 * The engine here is Opengrep, in a separate process. It exits 0 with an empty
 * `results` array and the reason in `errors` when it could not resolve a
 * config, and it exits 7 with a rejected rule. If this module reported only the
 * findings, both would arrive as "this rule fired nowhere" — a wrong diagnosis
 * of a healthy pack, and a rule that was never run would read as a rule that
 * was measured.
 *
 * So a run is either `ok` with a report to read, or `not-run` with the reason.
 * There is no third state where the findings are empty and the reason unknown.
 */

import { spawn } from 'node:child_process';
import { basename, dirname } from 'node:path';

export interface EngineFinding {
  /** The id Opengrep reported, which it prefixes with the config path. */
  rule: string;
  /** The file the finding landed in, relative to the tree the engine read. */
  file: string;
  /** 1-based line the finding starts on, when the engine reported one. */
  line?: number;
  /** 1-based line the finding ends on, when the engine reported one. */
  endLine?: number;
  /** The rule's `fix:` with metavariables substituted, when the rule declares one. */
  fix?: string;
  start?: { line?: number; col?: number; offset?: number };
  end?: { line?: number; col?: number; offset?: number };
}

export type EngineRun =
  | { status: 'ok'; version: string; findings: EngineFinding[]; scanned: string[]; exitCode: number }
  | { status: 'not-run'; reason: string };

export interface EngineRequest {
  /** The binary: `opengrep` on PATH, or a path to one. */
  binary: string;
  /** The pack file to configure the run with, absolute. */
  packFile: string;
  /** The directory to read, absolute. Its parent is the working directory. */
  tree: string;
  timeoutMs: number;
}

interface EngineError {
  level?: string;
  type?: string;
  message?: string;
  rule_id?: string;
}

interface EngineOutput {
  results?: Array<{
    check_id?: string;
    path?: string;
    start?: { line?: number; col?: number; offset?: number };
    end?: { line?: number; col?: number; offset?: number };
    extra?: { fix?: string };
  }>;
  errors?: EngineError[];
  paths?: { scanned?: string[] };
}

/** The last line of stderr, which is the tool's own words about its failure. */
function lastLine(text: string): string {
  const lines = text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '');
  return lines[lines.length - 1] ?? '';
}

/** The first error-level entry, which is the one that stopped the run. */
function firstError(output: EngineOutput): EngineError | null {
  const errors = output.errors ?? [];
  return errors.find((error) => error.level === 'error') ?? null;
}

/**
 * The engine's version, or the reason it could not be started.
 *
 * A missing binary is the case this exists for: a command that reported "0 of
 * 0 rules failed" because it never ran is worse than no command at all.
 */
async function engineVersion(binary: string, timeoutMs: number): Promise<{ version: string } | { reason: string }> {
  return new Promise((resolve) => {
    const child = spawn(binary, ['--version'], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), Math.min(timeoutMs, 15_000));
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('error', (error: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      resolve({
        reason:
          error.code === 'ENOENT'
            ? `${binary} is not on PATH. Install Opengrep 2.0.0, or pass --engine <path to the binary>.`
            : `${binary} could not be started: ${error.message}`,
      });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      const version = stdout.trim().split('\n')[0] ?? '';
      if (code !== 0 || version === '') {
        resolve({ reason: `${binary} --version exited ${code}: ${lastLine(stderr) || 'no version printed'}` });
        return;
      }
      resolve({ version });
    });
  });
}

/**
 * `opengrep scan` over one tree with one pack, as a report or as a reason.
 *
 * The run reads a copy of the fixtures outside the repository, because Opengrep
 * skips `tests/` and `vendor/` by default and a fixture tree inside `tests/`
 * would be scanned as nothing. `--no-git-ignore` and an unset `SEMGREP_RULES`
 * come from the same concern: the answer must be about this pack, not about a
 * `.gitignore` or an environment variable the machine happened to carry.
 */
export async function runEngine(request: EngineRequest): Promise<EngineRun> {
  const probe = await engineVersion(request.binary, request.timeoutMs);
  if ('reason' in probe) return { status: 'not-run', reason: probe.reason };

  const environment = { ...process.env };
  delete environment['SEMGREP_RULES'];
  delete environment['OPENGREP_RULES'];

  const argv = [
    'scan',
    '--config',
    request.packFile,
    '--json',
    '--quiet',
    '--no-git-ignore',
    '--disable-version-check',
    basename(request.tree),
  ];

  return new Promise((resolve) => {
    const child = spawn(request.binary, argv, {
      cwd: dirname(request.tree),
      stdio: ['ignore', 'pipe', 'pipe'],
      env: environment,
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    // A command that waits for its own hung child cannot report the wait: the
    // answer is decided when the timeout fires, not when the pipes finally
    // close, because a child that forked a grandchild may hold them for ever.
    let timedOut = false;
    const settle = (outcome: EngineRun): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(outcome);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
      settle({
        status: 'not-run',
        reason: `${request.binary} did not finish within ${Math.round(request.timeoutMs / 1000)} s, so no rule was tested.`,
      });
    }, request.timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('error', (error) => {
      settle({ status: 'not-run', reason: `${request.binary} could not be started: ${error.message}` });
    });
    child.on('close', (code) => {
      if (timedOut) return;

      let output: EngineOutput;
      try {
        output = JSON.parse(stdout) as EngineOutput;
      } catch {
        // The tool's own message first: an unparseable report is usually a
        // crash, and stderr says which one.
        const detail = lastLine(stderr);
        settle({
          status: 'not-run',
          reason: `${request.binary} exited ${code} without a JSON report${detail === '' ? '' : `: ${detail}`}`,
        });
        return;
      }

      const error = firstError(output);
      if (error !== null) {
        const named = error.rule_id ? `${error.rule_id}: ` : '';
        settle({
          status: 'not-run',
          reason: `${request.binary} rejected the pack, ${named}${error.message ?? error.type ?? 'no message'}`.replace(
            /\n/g,
            ' '
          ),
        });
        return;
      }

      // 0 is a run with no findings, 1 is a run with findings. Anything else is
      // the tool reporting a problem through its exit status alone.
      if (code !== 0 && code !== 1) {
        settle({
          status: 'not-run',
          reason: `${request.binary} exited ${code}${lastLine(stderr) === '' ? '' : `: ${lastLine(stderr)}`}`,
        });
        return;
      }

      // Every path the engine prints is relative to its working directory,
      // which is the tree's parent. Callers reason about the tree, so the
      // prefix is removed here, once, rather than in each of them.
      const treeName = basename(request.tree);
      const inside = (file: string): string => {
        const normalized = file.replace(/\\/g, '/').replace(/^\.\//, '');
        return normalized.startsWith(`${treeName}/`) ? normalized.slice(treeName.length + 1) : normalized;
      };

      settle({
        status: 'ok',
        version: probe.version,
        findings: (output.results ?? []).map((result) => ({
          rule: String(result.check_id ?? ''),
          file: inside(String(result.path ?? '')),
          ...(typeof result.start?.line === 'number' ? { line: result.start.line } : {}),
          ...(typeof result.end?.line === 'number' ? { endLine: result.end.line } : {}),
          ...(typeof result.extra?.fix === 'string' ? { fix: result.extra.fix } : {}),
          ...(result.start ? { start: result.start } : {}),
          ...(result.end ? { end: result.end } : {}),
        })),
        scanned: (output.paths?.scanned ?? []).map(inside),
        exitCode: code,
      });
    });
  });
}
