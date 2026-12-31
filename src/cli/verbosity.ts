/**
 * CLI diagnostic verbosity (SEM-OPS-029).
 *
 * `--verbose` shows the rules that matched and the files that failed to parse,
 * `--debug` adds per-scanner and coverage detail, and `--quiet` leaves only the
 * findings. Verbosity changes diagnostics, never what is scanned or how a
 * finding is judged.
 */

export type Verbosity = 'quiet' | 'normal' | 'verbose' | 'debug';

export interface VerbosityFlags {
  quiet: boolean;
  verbose: boolean;
  debug: boolean;
}

/** One level from three flags, or the sentence for a contradiction. */
export function resolveVerbosity(flags: VerbosityFlags): { verbosity: Verbosity } | { error: string } {
  const chosen: string[] = [];
  if (flags.quiet) chosen.push('--quiet');
  if (flags.verbose) chosen.push('--verbose');
  if (flags.debug) chosen.push('--debug');
  if (chosen.length > 1) {
    return { error: `${chosen.join(' and ')} select different diagnostic levels; give one` };
  }
  if (flags.quiet) return { verbosity: 'quiet' };
  if (flags.debug) return { verbosity: 'debug' };
  if (flags.verbose) return { verbosity: 'verbose' };
  return { verbosity: 'normal' };
}

/** Whether run diagnostics are printed at all. Findings are printed either way. */
export function diagnosticsEnabled(verbosity: Verbosity): boolean {
  return verbosity !== 'quiet';
}

export function verboseDiagnosticsEnabled(verbosity: Verbosity): boolean {
  return verbosity === 'verbose' || verbosity === 'debug';
}

export function debugDiagnosticsEnabled(verbosity: Verbosity): boolean {
  return verbosity === 'debug';
}

export interface VerboseDiagnostics {
  /** Rule ids that produced at least one finding in this run. */
  rules: readonly string[];
  /** Files the analysis could not parse cleanly. */
  parseFailures: readonly string[];
  /** Rule sources the engine could not apply. */
  sourceErrors: readonly { id: string; reason: string }[];
}

/** The lines `--verbose` adds. Deterministic order, one claim per line. */
export function verboseLines(input: VerboseDiagnostics): string[] {
  const rules = [...new Set(input.rules)].sort();
  const lines = [
    rules.length === 0 ? 'Verbose rules: none matched.' : `Verbose rules: ${rules.join(', ')}.`,
    input.parseFailures.length === 0
      ? 'Verbose parse failures: none.'
      : `Verbose parse failures: ${input.parseFailures.join(', ')}.`,
  ];
  for (const error of input.sourceErrors) {
    lines.push(`Verbose rule source ${error.id}: ${error.reason}`);
  }
  return lines;
}

export interface DebugDiagnostics {
  scanners: readonly { id: string; status: string; durationMs: number | null; reason: string | null }[];
  coverage: {
    seen: number;
    indexed: number;
    notAnalysed: number;
    graphStatus: string;
    graphReason: string | null;
  } | null;
}

/** The lines `--debug` adds on top of `--verbose`: scanner and coverage accounting. */
export function debugLines(input: DebugDiagnostics): string[] {
  const lines = input.scanners.map((scanner) => {
    const duration = scanner.durationMs === null ? '' : ` durationMs=${Math.round(scanner.durationMs)}`;
    const reason = scanner.reason ? ` reason=${scanner.reason}` : '';
    return `Debug scanner ${scanner.id}: status=${scanner.status}${duration}${reason}`;
  });
  if (input.coverage) {
    const reason = input.coverage.graphReason ? ` (${input.coverage.graphReason})` : '';
    lines.push(
      `Debug coverage: seen=${input.coverage.seen} indexed=${input.coverage.indexed} notAnalysed=${input.coverage.notAnalysed} graph=${input.coverage.graphStatus}${reason}`,
    );
  }
  return lines;
}
