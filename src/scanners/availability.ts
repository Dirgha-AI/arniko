/**
 * Asking whether a scanner binary runs, once per process and at the same time.
 *
 * The answer costs 100–130 ms for these tools, because each is an interpreter
 * or a native runtime that has to start before it can print a version. Every
 * adapter asked the question for itself, and a scan asked it inside its
 * concurrency limit, so an `--all` scan paid a chain of interpreter starts
 * before it began any real work.
 *
 * Two properties fix that without changing the question:
 *
 * - **Once per process.** The first caller starts the process and everyone else
 *   awaits the same promise, so a server that scans repeatedly pays for the
 *   probe once, and two adapters sharing a binary cannot run it twice.
 * - **At the same time.** The promise starts when it is asked for, not when it
 *   is awaited, so a caller that asks about every scanner before running any of
 *   them starts all the probes at once.
 *
 * The probe itself is `probeBinary` in `versions.ts`: missing, corrupt and
 * unsupported are three different facts, and only the first is "not installed".
 */

import { failedResult, skippedResult } from './contract.js';
import { probeBinary, resetProbeCache, type BinaryProbe } from './versions.js';
import type { ScanResult, ScanTarget } from '../types/index.js';

/** Forgets every remembered answer. Tests use it; a scan never needs to. */
export function resetAvailabilityCache(): void {
  resetProbeCache();
}

/**
 * Probes a tool binary and returns the structured answer.
 *
 * `tool` selects the supported version range and the key the reported version
 * is recorded under for the contract document.
 */
export function probeTool(
  tool: string,
  command: string,
  args: readonly string[],
  timeoutMs = 2_000
): Promise<BinaryProbe> {
  return probeBinary(command, args, timeoutMs, tool);
}

/**
 * True when `<command> <args>` runs, exits 0 and reports a parseable version
 * inside the tool's supported range.
 *
 * A binary that hangs is not an available binary, so the answer is bounded. The
 * timeout belongs to the first caller, because the key is the invocation: the
 * same adapter asks again with the same arguments.
 */
export async function probeOnce(
  command: string,
  args: readonly string[],
  timeoutMs = 2_000,
  tool?: string
): Promise<boolean> {
  return (await probeBinary(command, args, timeoutMs, tool)).kind === 'ok';
}

/**
 * Turns a failed probe into the honest scan outcome, or null when it is ok.
 *
 * Missing → `skipped` with `binary_missing`; unsupported version → `skipped`
 * with `version_unsupported`; corrupt (non-zero, signal, timeout, unparseable)
 * → `failed` with `version_unverified`. The reason wording carries the skip
 * classification for `skipReasonFor` and the failure kind is set structurally.
 */
export function probeUnavailable(
  tool: string,
  target: ScanTarget,
  startedAt: number | Date,
  probe: BinaryProbe,
  command: string,
  args: readonly string[],
  hint?: string
): ScanResult | null {
  const checked = `${command} ${args.join(' ')}`.trim();
  const suffix = hint ? `; ${hint}` : '';
  switch (probe.kind) {
    case 'ok':
      return null;
    case 'missing':
      return skippedResult(tool, target, startedAt, `${tool} CLI not found (checked \`${checked}\`)${suffix}`);
    case 'unsupported':
      return skippedResult(
        tool,
        target,
        startedAt,
        `${tool} version ${probe.version} is outside the supported range ${probe.range} (version_unsupported)${suffix}`
      );
    case 'corrupt':
      return failedResult(
        tool,
        target,
        startedAt,
        `${tool} version check failed (version_unverified): ${probe.reason}${suffix}`,
        [],
        'version_unverified'
      );
  }
}
