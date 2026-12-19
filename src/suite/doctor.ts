/**
 * The doctor: ask every registered module whether it is here, and say what it
 * said.
 *
 * It never throws for a missing module: a missing module is a row with a
 * reason, and the exit code is the only judgement (1 when a required module is
 * missing; an optional one never fails the command). That keeps the promise
 * `src/scanners/execution.ts` makes for scanners - failed is not clean - in the
 * one place that reports the whole suite.
 */

import { SUITE_MODULES, type ProbeEnvironment, type ProbeResult, type SuiteModule } from './registry.js';

export interface ModuleStatus {
  readonly module: SuiteModule;
  readonly result: ProbeResult;
}

export interface DoctorReport {
  readonly statuses: readonly ModuleStatus[];
  /** True when every required module is available. */
  readonly ok: boolean;
  readonly missingRequired: readonly string[];
}

export async function runDoctor(env: ProbeEnvironment, modules: readonly SuiteModule[] = SUITE_MODULES): Promise<DoctorReport> {
  const statuses: ModuleStatus[] = [];
  for (const module of modules) {
    let result: ProbeResult;
    try {
      result = await module.probe(env);
    } catch (error) {
      result = {
        available: false,
        reason: `the probe itself failed: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    statuses.push({ module, result });
  }
  const missingRequired = statuses
    .filter((s) => s.module.required && !s.result.available)
    .map((s) => s.module.id);
  return { statuses, ok: missingRequired.length === 0, missingRequired };
}

/** One line per module: id, state, version, and the reason when there is one. */
export function formatDoctor(report: DoctorReport): string[] {
  const lines: string[] = [];
  for (const { module, result } of report.statuses) {
    const state = result.available ? 'available' : module.required ? 'MISSING (required)' : 'missing';
    const version = result.version ? ` ${result.version}` : '';
    const reason = result.reason ? ` - ${result.reason}` : '';
    const install = !result.available ? ` - install: ${module.install}` : '';
    lines.push(`${module.id.padEnd(9)} ${state}${version}  [${module.command}]${reason}${install}`);
  }
  lines.push(
    report.ok
      ? 'suite: every required module is available'
      : `suite: missing required ${report.missingRequired.join(', ')}`,
  );
  return lines;
}

/** The same report as data, for `--json`. */
export function doctorJson(report: DoctorReport): unknown {
  return {
    ok: report.ok,
    missingRequired: report.missingRequired,
    modules: report.statuses.map(({ module, result }) => ({
      id: module.id,
      command: module.command,
      package: module.packageName,
      kind: module.kind,
      required: module.required,
      available: result.available,
      ...(result.version ? { version: result.version } : {}),
      ...(result.reason ? { reason: result.reason } : {}),
      install: module.install,
      ifMissing: module.ifMissing,
    })),
  };
}
