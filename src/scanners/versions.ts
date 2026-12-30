/**
 * Binary probe v2: missing, corrupt and wrong-version are three different facts.
 *
 * A scanner that does not exist on the machine is a skip with `binary_missing`.
 * A scanner whose version command fails, hangs, dies from a signal or prints
 * something that is not a version is a broken install: it is reported `failed`
 * with `version_unverified` so a corrupt binary never reads as "not installed"
 * and never runs against a target. A scanner that answers with a version outside
 * the range this build knows how to drive is a skip with `version_unsupported`,
 * because running a major version nobody tested is how a report silently loses
 * or misreads findings.
 *
 * The probe runs through `spawnTool` (no shell, argv only), captures stdout and
 * stderr together, bounds the process, and remembers the answer for the life of
 * the process. `resetAvailabilityCache()` forgets both the probe answers and the
 * versions they reported; tests use it, a scan never needs to.
 */

import type { ChildProcess } from 'node:child_process';
import { spawnTool } from './toolProcess.js';

export interface ToolVersionRange {
  /** Lowest supported version, inclusive (`major.minor.patch`). */
  min: string;
  /** Highest supported version, inclusive. Absent means no upper bound. */
  max?: string;
  /** Versions this build has been exercised against. */
  tested: string[];
  /** False until the range was measured against the real tool. */
  verified: boolean;
}

/**
 * Supported ranges per tool id. The two pinned engines carry measured ranges;
 * the rest record the version their fixtures were captured from and stay
 * `verified: false` until a real run measures them. Version ranges are facts
 * about upstream tools, not vendored code.
 */
export const TOOL_VERSIONS: Record<string, ToolVersionRange> = {
  opengrep: { min: '2.0.0', max: '2.99.99', tested: ['2.0.0'], verified: true },
  betterleaks: { min: '1.10.1', max: '1.99.99', tested: ['1.10.1'], verified: true },
  garak: { min: '0.9.0', tested: ['0.10.0'], verified: false },
  bearer: { min: '0.1.0', tested: [], verified: false },
  trufflehog: { min: '0.1.0', tested: [], verified: false },
  trivy: { min: '0.50.0', tested: ['0.76.2'], verified: false },
  bandit: { min: '1.0.0', tested: ['1.9.4'], verified: false },
  codeql: { min: '2.0.0', tested: ['2.19.0'], verified: false },
  checkov: { min: '1.0.0', tested: ['1.2.3'], verified: false },
  grype: { min: '0.50.0', tested: [], verified: false },
  promptfoo: { min: '0.100.0', tested: ['0.100.0'], verified: false },
  snyk: { min: '1.0.0', tested: ['1.1293.0'], verified: false },
  'owasp-dependency-check': { min: '9.0.0', tested: ['12.0.0'], verified: false },
  deepteam: { min: '1.0.0', tested: ['1.0.0'], verified: false },
  kics: { min: '1.7.0', tested: [], verified: false },
  'osv-scanner': { min: '1.0.0', tested: [], verified: false },
  syft: { min: '0.100.0', tested: [], verified: false },
  scorecard: { min: '4.0.0', tested: ['5.1.0'], verified: false },
  gosec: { min: '2.0.0', tested: ['2.29.0'], verified: false },
  detekt: { min: '1.0.0', tested: ['1.23.8'], verified: false },
  spotbugs: { min: '4.0.0', tested: ['4.8.6'], verified: false },
};

export type BinaryProbe =
  | { kind: 'ok'; version: string; raw: string }
  | { kind: 'missing' }
  | { kind: 'corrupt'; reason: string }
  | { kind: 'unsupported'; version: string; range: string };

interface Semver {
  major: number;
  minor: number;
  patch: number;
}

const VERSION_PATTERN = /v?(\d+)\.(\d+)\.(\d+)/;
const MAX_OUTPUT = 64_000;

/** Parses the first `major.minor.patch` in a tool's version output. */
export function parseVersion(text: string): string | null {
  const match = VERSION_PATTERN.exec(text);
  if (!match) return null;
  return `${Number(match[1])}.${Number(match[2])}.${Number(match[3])}`;
}

function toSemver(version: string): Semver | null {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

export function compareVersions(left: string, right: string): number {
  const a = toSemver(left);
  const b = toSemver(right);
  if (!a || !b) return left < right ? -1 : left > right ? 1 : 0;
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

/** The declared range for a tool id, or undefined when no range is known yet. */
export function rangeForTool(tool: string | undefined): ToolVersionRange | undefined {
  if (!tool) return undefined;
  return TOOL_VERSIONS[tool];
}

/** A stable, human-readable range string carried on an `unsupported` result. */
export function formatRange(range: ToolVersionRange): string {
  return range.max ? `>=${range.min} <=${range.max}` : `>=${range.min}`;
}

/** Whether a parsed version falls inside the declared range. */
export function inRange(version: string, range: ToolVersionRange): boolean {
  if (compareVersions(version, range.min) < 0) return false;
  if (range.max && compareVersions(version, range.max) > 0) return false;
  return true;
}

const probes = new Map<string, Promise<BinaryProbe>>();
const versions = new Map<string, string>();

/** Forgets every remembered probe and every version it reported. */
export function resetProbeCache(): void {
  probes.clear();
  versions.clear();
}

/** The version last reported by a successful probe for `tool`, if any. */
export function recordedVersion(tool: string): string | undefined {
  return versions.get(tool);
}

/** Every version reported by a successful probe this process, keyed by tool. */
export function recordedVersions(): Record<string, string> {
  return Object.fromEntries(versions);
}

function inferTool(command: string): string | undefined {
  const base = command.split(/[\\/]/).pop() ?? command;
  const name = base.replace(/\.(exe|cmd|bat|com)$/i, '');
  return Object.hasOwn(TOOL_VERSIONS, name) ? name : undefined;
}

/**
 * Probes `<command> <args>` and answers ok/missing/corrupt/unsupported.
 *
 * `tool` selects the declared range and the key versions are recorded under. It
 * is optional so a bare probe still distinguishes a missing binary from a broken
 * one; when omitted, the command's basename is used if it names a known tool.
 */
export function probeBinary(
  command: string,
  args: readonly string[],
  timeoutMs = 2_000,
  tool?: string
): Promise<BinaryProbe> {
  const toolId = tool ?? inferTool(command);
  // PATH is part of the question: a bare command name resolves differently when
  // the environment changes, which tests do between cases.
  const key = `${command}\u0000${args.join('\u0000')}\u0000${toolId ?? ''}\u0000${process.env.PATH ?? ''}`;
  const cached = probes.get(key);
  if (cached) return cached;

  const answer = runProbe(command, args, timeoutMs, toolId);
  probes.set(key, answer);
  return answer;
}

function runProbe(
  command: string,
  args: readonly string[],
  timeoutMs: number,
  tool: string | undefined
): Promise<BinaryProbe> {
  return new Promise<BinaryProbe>((resolve) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    let timer: NodeJS.Timeout | undefined;

    const settle = (result: BinaryProbe): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (result.kind === 'ok' && tool) versions.set(tool, result.version);
      resolve(result);
    };

    let child: ChildProcess;
    try {
      child = spawnTool(command, [...args], {
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (error) {
      settle({
        kind: 'corrupt',
        reason: `could not start: ${error instanceof Error ? error.message : String(error)}`,
      });
      return;
    }

    timer = setTimeout(() => {
      try {
        child.kill('SIGTERM');
      } catch {
        // The child is already gone; the timeout is still the answer.
      }
      settle({ kind: 'corrupt', reason: `version check timed out after ${timeoutMs}ms` });
    }, Math.max(1, timeoutMs));
    timer.unref?.();

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < MAX_OUTPUT) stdout += chunk.toString().slice(0, MAX_OUTPUT - stdout.length);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < MAX_OUTPUT) stderr += chunk.toString().slice(0, MAX_OUTPUT - stderr.length);
    });
    child.on('error', (error: NodeJS.ErrnoException) => {
      if (error.code === 'ENOENT') {
        settle({ kind: 'missing' });
        return;
      }
      settle({ kind: 'corrupt', reason: `could not start: ${error.message}` });
    });
    child.on('close', (code: number | null, signal: NodeJS.Signals | null) => {
      const raw = `${stdout}\n${stderr}`.trim();
      if (signal) {
        settle({ kind: 'corrupt', reason: `version check was killed by ${signal}` });
        return;
      }
      if (code !== 0) {
        const detail = stderr.trim().split(/\r?\n/).filter(Boolean).at(-1);
        settle({
          kind: 'corrupt',
          reason: `version check exited with code ${code ?? 'none'}${detail ? `: ${detail}` : ''}`,
        });
        return;
      }
      const version = parseVersion(raw);
      if (!version) {
        const sample = raw.replace(/\s+/g, ' ').slice(0, 80);
        settle({
          kind: 'corrupt',
          reason: `version output was not parseable${sample ? `: ${sample}` : ' (empty output)'}`,
        });
        return;
      }
      const range = rangeForTool(tool);
      if (range && !inRange(version, range)) {
        settle({ kind: 'unsupported', version, range: formatRange(range) });
        return;
      }
      settle({ kind: 'ok', version, raw });
    });
  });
}
