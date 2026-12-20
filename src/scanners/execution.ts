/**
 * The one place that decides whether a scanner tool said "nothing found".
 *
 * Every adapter shells out to its tool and every one of them used to make that
 * decision itself, in its own words: opengrep read a fatal rule error as a clean
 * scan because the process exited 0, betterleaks read a lost report as clean,
 * bearer did the same with an empty document, and purpleLlama reported eighteen
 * findings for probes nothing answered. Five instances of one defect in one
 * batch is not five bugs; it is a missing abstraction, and every new adapter was
 * a coin flip on the product's central claim.
 *
 * A tool has three outcomes — it found things, it ran and found nothing, or it
 * broke — and the third one is never allowed to look like the second. This
 * module owns the rules that separate them, and each tool's own way of signalling
 * them is declared in the registry beside its licence:
 *
 * 1. **Non-zero because it found something is not a failure.** TruffleHog exits
 *    183 with secrets and Gitleaks-family tools exit 1; Semgrep-family tools
 *    exit 0 either way. `signals.ran` names the codes that carry a report, so no
 *    adapter guesses.
 * 2. **Exit 0 with an empty or whitespace report is a failure, not clean.** A
 *    report that did not arrive is not a report of nothing.
 * 3. **A report that does not parse is `failed`/`parse_error`, including valid
 *    JSON of the wrong shape** — the parse function throws and the wrapper
 *    reports it rather than returning an empty findings list.
 * 4. **A tool that writes diagnostics to stderr and no report is `failed`**, and
 *    the reason carries the last stderr line, because that is what an operator
 *    pastes into a search.
 * 5. **Only `signals.empty` can call a report clean.** It is the tool's own
 *    statement that its document means "nothing found", and it lives with the
 *    tool's other facts rather than in the adapter.
 * 6. **A report that names its own failures is not a report of nothing.** Tools
 *    that keep going after part of their work fails say so in the document:
 *    bandit's `errors`, checkov's `parsing_errors`, dependency-check's
 *    `scanInfo.analysisExceptions`, a SARIF `executionSuccessful: false` or an
 *    error-level `toolExecutionNotifications`. Each adapter supplies its tool's
 *    list and `failedForReportedErrors` in the contract owns the decision, so a
 *    report with no findings beside those errors is `failed`/`parse_error` rather
 *    than clean, and a report with findings keeps them.
 *
 * A `file`-report tool with no `readReport` is a programming error and throws:
 * an adapter that cannot express how its tool reports is a design problem to
 * solve here, not an exemption to grant.
 */

import { spawnSync, type ChildProcess } from 'node:child_process';
import type { FailureKind } from '../contract/types.js';
import { assertInputSize, assertJsonDepth, InputLimitError } from '../safety/input-limits.js';
import { spawnTool } from './toolProcess.js';

/** Where a report that "found something" is separated from one that did not. */
export interface ToolSignals<T = unknown> {
  /** Exit codes that carry a report. Anything else is a broken run. */
  ran: readonly number[];
  /**
   * The stream or file the report arrives on, or `none` for a setup command —
   * `codeql database create` is one — whose only outcome is its exit status.
   * Rules 2 and 3 do not apply where there is no report to be missing.
   */
  report: 'stdout' | 'file' | 'none';
  /**
   * Some tools write a document either way. A few — the JSON-lines emitters —
   * write nothing at all when they find nothing, and for those an empty stream
   * is a clean run. Only this declaration may say so; without it rule 2 applies
   * and an empty stream is a failure.
   */
  emptyStream?: 'clean';
  /** The tool's own "nothing found" document shape. Nothing else may say clean. */
  empty: (report: T) => boolean;
}

/** One invocation of a scanner CLI. No shell, ever: every argument is one argv entry. */
export interface ToolInvocation<T = unknown> {
  /** The adapter's tool id, used in reasons: "opengrep". */
  tool: string;
  bin: string;
  args: readonly string[];
  signals: ToolSignals<T>;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  /** How long the tool may run. Defaults to five minutes. */
  timeoutMs?: number;
  /**
   * Stop the tool once stdout and stderr together exceed this many bytes.
   *
   * A report is read in full, so an adapter that accepts an unbounded stream is
   * accepting an unbounded allocation from a tool that may be walking a
   * repository it was pointed at. The cap is the adapter's choice; the default
   * is no cap, because every existing tool's report already has its own size.
   */
  maxOutputBytes?: number;
  /** For `report: 'file'` tools: the report the tool wrote, or null if none. */
  readReport?: () => Promise<string | null>;
}

interface RunShape {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  /** The child was stopped because it wrote more than the invocation allows. */
  outputLimit: boolean;
  durationMs: number;
  /** The process never started; the message says why. */
  spawnError?: string;
  /** The process was stopped because its output crossed the cap. */
  outputLimit?: string;
}

export type ToolRun<T> =
  | {
      outcome: 'report';
      report: T;
      /** `signals.empty` said this report means "nothing found". */
      empty: boolean;
      exitCode: number | null;
      stdout: string;
      stderr: string;
      durationMs: number;
    }
  | {
      outcome: 'failed';
      reason: string;
      failureKind: FailureKind;
      exitCode: number | null;
      stdout: string;
      stderr: string;
      durationMs: number;
      timedOut: boolean;
    };

const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;
const KILL_GRACE_MS = 2_000;

/** A scanner report is data, not an unbounded stream. */
export const MAX_TOOL_OUTPUT_BYTES = 8 * 1024 * 1024;

/** The last non-blank line of stderr, which is the one an operator would quote. */
export function lastStderrLine(stderr: string): string | undefined {
  const lines = stderr
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return lines.at(-1);
}

/** Delimiters a tool's wrapper prints around captured output: `-- end git output --`. */
const OUTPUT_MARKER = /^-{2,}\s*(end|begin|start)?\s*[\w ]*output\s*-{2,}$/i;

/** The line that reads like the tool's own error, rather than its noise. */
const ERROR_LINE = /\b(fatal|error|refus|denied|dubious|permission|not permitted|no such|cannot|failed|invalid)\b/i;

/**
 * The line from stderr that explains the failure.
 *
 * The last line is usually it, but not when a tool ends its output with a
 * delimiter of its own: bearer refuses a repository owned by another uid and git
 * prints `fatal: detected dubious ownership in repository at ...` followed by
 * `-- end git output --`, and reporting the delimiter tells an operator nothing
 * about the fix. A line that names an error wins, then the last line that is not
 * a delimiter, then the last line there is.
 */
export function toolErrorLine(stderr: string): string | undefined {
  const lines = stderr
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !OUTPUT_MARKER.test(line));
  if (lines.length === 0) return lastStderrLine(stderr);
  const named = [...lines].reverse().find((line) => ERROR_LINE.test(line));
  return named ?? lines.at(-1);
}

function seconds(ms: number): string {
  return `${Math.round(ms / 100) / 10}s`;
}

/**
 * Runs a scanner CLI and answers with the report, or with the reason it broke.
 *
 * `parse` is the adapter's own parser: it receives the report text and returns
 * whatever shape the adapter works with. It must throw on anything it cannot
 * read, which is what turns a wrong-shaped document into `parse_error` instead
 * of an empty findings list.
 */
export async function runTool<T>(
  invocation: ToolInvocation<T>,
  parse: (text: string) => T
): Promise<ToolRun<T>> {
  const { tool, signals } = invocation;
  if (signals.report === 'file' && !invocation.readReport) {
    throw new TypeError(
      `${tool} declares a file report and no readReport: the adapter has to tell the wrapper where its tool writes`
    );
  }

  const shape = await runProcess(invocation);
  const failed = (reason: string, failureKind: FailureKind): ToolRun<T> => ({
    outcome: 'failed',
    reason,
    failureKind,
    exitCode: shape.exitCode,
    stdout: shape.stdout,
    stderr: shape.stderr,
    durationMs: shape.durationMs,
    timedOut: shape.timedOut,
  });

  if (shape.spawnError) {
    return failed(`${tool} could not be started: ${shape.spawnError}`, 'internal');
  }

  if (shape.outputLimit) {
    return failed(shape.outputLimit, 'internal');
  }

  if (shape.timedOut) {
    return failed(
      `${tool} timed out after ${seconds(invocation.timeoutMs ?? DEFAULT_TIMEOUT_MS)}${stderrSuffix(shape.stderr)}`,
      'timeout'
    );
  }

  if (shape.outputLimit) {
    return failed(
      `${tool} wrote more than ${invocation.maxOutputBytes} bytes of output and was stopped`,
      'internal'
    );
  }

  if (shape.signal) {
    return failed(`${tool} was killed by ${shape.signal} before it finished${stderrSuffix(shape.stderr)}`, 'crash');
  }

  if (shape.exitCode === null || !signals.ran.includes(shape.exitCode)) {
    return failed(
      `${tool} exited with code ${shape.exitCode ?? 'none'}: ${toolErrorLine(shape.stderr) ?? 'no error output'}`,
      'exit_nonzero'
    );
  }

  if (signals.report === 'none') {
    return {
      outcome: 'report',
      report: parse(''),
      empty: false,
      exitCode: shape.exitCode,
      stdout: shape.stdout,
      stderr: shape.stderr,
      durationMs: shape.durationMs,
    };
  }

  let text: string | null;
  try {
    text = signals.report === 'file' ? await invocation.readReport!() : shape.stdout;
  } catch (error) {
    // The report the tool wrote could not be read. That is a broken run, not a
    // thrown exception: a caller keeps whatever it had collected so far.
    return failed(
      `${tool} wrote a report that could not be read: ${error instanceof Error ? error.message : String(error)}`,
      'internal'
    );
  }
  const where = signals.report === 'file' ? 'a report file' : 'stdout';
  if (signals.emptyStream === 'clean' && (text === null || text.trim().length === 0)) {
    return {
      outcome: 'report',
      // Nothing to parse: the declaration says an empty stream is this tool's
      // clean run, and there is no report to hand back.
      report: undefined as T,
      empty: true,
      exitCode: shape.exitCode,
      stdout: shape.stdout,
      stderr: shape.stderr,
      durationMs: shape.durationMs,
    };
  }
  if (text === null || text.trim().length === 0) {
    return failed(
      `${tool} exited ${shape.exitCode} having written no report to ${where}${stderrSuffix(shape.stderr)}`,
      'internal'
    );
  }

  try {
    assertInputSize(text, `${tool} report`);
    // Full JSON documents get a depth check here. JSON-lines reports fail this
    // parse and are left to the adapter, which parses line by line.
    if (text.trimStart().startsWith('{') || text.trimStart().startsWith('[')) {
      try {
        assertJsonDepth(JSON.parse(text) as unknown, `${tool} report`);
      } catch (error) {
        if (error instanceof InputLimitError) throw error;
      }
    }
  } catch (error) {
    return failed(error instanceof Error ? error.message : String(error), 'internal');
  }

  let report: T;
  let empty: boolean;
  try {
    report = parse(text);
    // The declaration's own shape check runs here, inside the same guard: a
    // document the tool never writes is a parse failure, not an empty result.
    empty = signals.empty(report);
  } catch (error) {
    return failed(
      `${tool} wrote a report that does not parse: ${error instanceof Error ? error.message : String(error)}`,
      'parse_error'
    );
  }

  return {
    outcome: 'report',
    report,
    empty,
    exitCode: shape.exitCode,
    stdout: shape.stdout,
    stderr: shape.stderr,
    durationMs: shape.durationMs,
  };
}

function stderrSuffix(stderr: string): string {
  const line = toolErrorLine(stderr);
  return line ? `; stderr: ${line}` : '';
}

/**
 * Terminate the scanner and everything it started.
 *
 * A scanner can spawn a child that outlives the parent (a compiler, a package
 * manager, a mining process). `child.kill()` signals only the direct child. On
 * POSIX the scanner is placed in its own process group, so the negative PID
 * reaches the group. On Windows, taskkill /T walks the tree.
 */
export function killProcessTree(
  child: ChildProcess,
  signal: NodeJS.Signals = 'SIGTERM',
): void {
  const pid = child.pid;
  if (!pid) return;

  if (process.platform === 'win32') {
    const args = ['/PID', String(pid), '/T'];
    if (signal === 'SIGKILL') args.push('/F');
    spawnSync('taskkill', args, { stdio: 'ignore', windowsHide: true });
    return;
  }

  try {
    process.kill(-pid, signal);
  } catch {
    try {
      child.kill(signal);
    } catch {
      // already gone
    }
  }
}

/** Spawns the tool with no shell, collects both streams, and enforces the clock. */
async function runProcess(invocation: Pick<ToolInvocation, 'bin' | 'args' | 'cwd' | 'env' | 'timeoutMs' | 'maxOutputBytes'>): Promise<RunShape> {
  const startedAt = Date.now();
  const timeoutMs = invocation.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxOutputBytes = invocation.maxOutputBytes;

  return new Promise<RunShape>((resolve) => {
    let stdout = '';
    let stderr = '';
    let outputBytes = 0;
    let outputLimit = false;
    let timedOut = false;
    let settled = false;
    let graceTimer: NodeJS.Timeout | undefined;
    let timer: NodeJS.Timeout | undefined;

    let outputLimit: string | undefined;
    // Assigned after spawnTool; appendOutput is only called once the child
    // exists.
    let child: ChildProcess;

    const settle = (
      exitCode: number | null,
      signal: NodeJS.Signals | null,
      spawnError?: string
    ): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (graceTimer) clearTimeout(graceTimer);
      resolve({ stdout, stderr, exitCode, signal, timedOut, outputLimit, durationMs: Date.now() - startedAt, spawnError });
    };

    // Some failures are thrown by native code before a child exists — Windows
    // refuses a batch file that way — so the spawn itself has to be guarded.
    try {
      child = spawnTool(invocation.bin, invocation.args, {
        shell: false,
        windowsHide: true,
        cwd: invocation.cwd,
        env: invocation.env,
        stdio: ['ignore', 'pipe', 'pipe'],
        // A POSIX process group lets the timeout kill grandchildren too. On
        // Windows, taskkill /T does the same job.
        detached: process.platform !== 'win32',
      });
    } catch (error) {
      settle(null, null, error instanceof Error ? error.message : String(error));
      return;
    }

    timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child, 'SIGTERM');
      graceTimer = setTimeout(() => {
        killProcessTree(child, 'SIGKILL');
        // A grandchild holding the pipe can keep `close` from ever firing, so
        // the deadline is the answer rather than the event: the run is over
        // whether or not the tool's children agree.
        setTimeout(() => settle(null, 'SIGKILL'), KILL_GRACE_MS);
      }, KILL_GRACE_MS);
      graceTimer.unref?.();
    }, timeoutMs);
    timer.unref?.();

    // Both streams count against one cap, and the bytes that crossed it are
    // dropped rather than kept: the point is that a runaway tool cannot make
    // this process allocate without bound. The run is reported as failed, so a
    // truncated report is never parsed as a shorter one.
    const collect = (chunk: Buffer, into: 'stdout' | 'stderr'): void => {
      outputBytes += chunk.length;
      if (maxOutputBytes !== undefined && outputBytes > maxOutputBytes) {
        if (!outputLimit) {
          outputLimit = true;
          killProcessTree(child, 'SIGTERM');
          const kill = setTimeout(() => killProcessTree(child, 'SIGKILL'), KILL_GRACE_MS);
          kill.unref?.();
        }
        return;
      }
      if (into === 'stdout') stdout += chunk.toString();
      else stderr += chunk.toString();
    };

    child.stdout?.on('data', (chunk: Buffer) => collect(chunk, 'stdout'));
    child.stderr?.on('data', (chunk: Buffer) => collect(chunk, 'stderr'));
    child.on('error', (error: Error) => {
      // An `error` event means no usable child: ENOENT, EACCES, or the native
      // refusal of a Windows batch file. It is not a run that broke; it is a
      // tool that never started.
      settle(null, null, error.message);
    });
    child.on('close', (code: number | null, signal: NodeJS.Signals | null) => settle(code, signal));
  });
}
