/**
 * The `ArnikoScan` custom resource: what a cluster author writes, and what the
 * operator is allowed to believe about it.
 *
 * The spec is small on purpose. A field that the operator cannot honour is a
 * promise in a schema, and this file is where a promise would be made. Every
 * field here changes what a scan does; nothing here is a placeholder for work
 * that has not been written.
 */

import { parseCron, type Cron } from './schedule.js';

export const API_GROUP = 'arniko.dirgha.ai';
export const API_VERSION = 'v1alpha1';
export const SCAN_KIND = 'ArnikoScan';
export const SCAN_PLURAL = 'arnikoscans';

/** Target kinds the orchestrator understands. */
export const TARGET_TYPES = ['repository', 'container', 'llm', 'infrastructure'] as const;
export type TargetType = (typeof TARGET_TYPES)[number];

export interface ArnikoScanSpec {
  /** A path the operator can read, or a container image reference. */
  target: string;
  targetType?: TargetType;
  tools?: string[];
  /** Five-field cron in UTC. Absent means one run, then no more. */
  schedule?: string;
  /** When true the operator runs nothing and leaves the recorded status alone. */
  suspend?: boolean;
}

/**
 * What the operator records about one run.
 *
 * `findings` is null whenever the run did not analyse anything. It is never a
 * zero standing in for a run that could not look: a reader that sums this field
 * across reports must not be able to turn a broken scanner into a clean bill of
 * health.
 */
export interface LastRun {
  scanId: string | null;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  /** Null until the run reached a terminal state. */
  findings: { total: number; bySeverity: Record<string, number> } | null;
  /** Whether any scanner completed. A run with none is not a result. */
  analysed: boolean | null;
  scanners: { completed: number; skipped: number; failed: number };
  /** True when the run failed after some scanners had already written findings. */
  partial?: true;
  error?: string;
}

export interface Condition {
  type: 'Ready' | 'ScanSucceeded';
  status: 'True' | 'False' | 'Unknown';
  reason: string;
  message: string;
  lastTransitionTime: string;
}

export interface ArnikoScanStatus {
  phase: 'Pending' | 'Running' | 'Succeeded' | 'Failed';
  /** The generation this status describes; a spec edit makes it stale. */
  observedGeneration?: number;
  lastRun?: LastRun;
  /** When the operator intends to scan next. Null when it never will again. */
  nextRunAt?: string | null;
  conditions?: Condition[];
}

export interface ObjectMeta {
  name: string;
  namespace?: string;
  generation?: number;
  resourceVersion?: string;
  creationTimestamp?: string;
}

export interface ArnikoScanResource {
  apiVersion?: string;
  kind?: string;
  metadata: ObjectMeta;
  spec?: unknown;
  status?: ArnikoScanStatus;
}

export interface ParsedSpec {
  target: string;
  targetType: TargetType;
  tools: string[] | null;
  /** Null when the CR asks for a single run. */
  cron: Cron | null;
  schedule: string | null;
  suspend: boolean;
}

export type SpecParse =
  | { ok: true; spec: ParsedSpec }
  | { ok: false; reason: string; message: string };

const fail = (reason: string, message: string): SpecParse => ({ ok: false, reason, message });

/**
 * Read a spec, or say why it cannot be honoured.
 *
 * A spec this function refuses is reported on the resource as `InvalidSpec`.
 * Returning an empty scan instead would be the operator's version of the defect
 * this product exists to avoid: a run that examined nothing, filed as done.
 */
export function parseScanSpec(raw: unknown): SpecParse {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return fail('InvalidSpec', 'spec is missing; the resource must carry spec.target');
  }
  const spec = raw as Record<string, unknown>;

  if (typeof spec['target'] !== 'string' || spec['target'].trim() === '') {
    return fail('InvalidSpec', 'spec.target is required and must be a non-empty string');
  }

  const targetType = spec['targetType'] ?? 'repository';
  if (typeof targetType !== 'string' || !(TARGET_TYPES as readonly string[]).includes(targetType)) {
    return fail(
      'InvalidSpec',
      `spec.targetType must be one of ${TARGET_TYPES.join(', ')}, got ${JSON.stringify(spec['targetType'])}`
    );
  }

  let tools: string[] | null = null;
  if (spec['tools'] !== undefined) {
    if (!Array.isArray(spec['tools']) || spec['tools'].some((tool) => typeof tool !== 'string' || tool === '')) {
      return fail('InvalidSpec', 'spec.tools must be a list of scanner names');
    }
    tools = spec['tools'] as string[];
  }

  let suspend = false;
  if (spec['suspend'] !== undefined) {
    if (typeof spec['suspend'] !== 'boolean') return fail('InvalidSpec', 'spec.suspend must be true or false');
    suspend = spec['suspend'];
  }

  let cron: Cron | null = null;
  let schedule: string | null = null;
  if (spec['schedule'] !== undefined) {
    if (typeof spec['schedule'] !== 'string') return fail('InvalidSpec', 'spec.schedule must be a cron string');
    const parsed = parseCron(spec['schedule']);
    if (!parsed.ok) return fail('InvalidSpec', `spec.schedule: ${parsed.message}`);
    cron = parsed.cron;
    schedule = spec['schedule'];
  }

  return {
    ok: true,
    spec: { target: spec['target'].trim(), targetType: targetType as TargetType, tools, cron, schedule, suspend },
  };
}
