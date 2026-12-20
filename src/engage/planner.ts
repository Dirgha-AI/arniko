/**
 * Deterministic planner: shipped DAST packs plus a mandate become an
 * `EngagementPlan`.
 *
 * No model, no network, no clock. The same input produces the same plan, in
 * the same order: packs by id, probes in the order the pack declares them.
 * Each step carries the pack's `AttackProbe`, with its request paths resolved
 * against `baseUrl` when one is given and left relative otherwise so the
 * runner can resolve them from the mandate.
 */

import { shippedDastPacks } from '../dast/load.js';
import type { AttackProbe } from '../oracle/types.js';
import type { Mandate } from '../scope/types.js';
import type { EngagementPlan, PlanStep } from './plan.js';

export interface PlanFromPacksInput {
  readonly id: string;
  readonly mandate: Mandate;
  /** Attack classes to include. Defaults to every shipped pack. */
  readonly classes?: readonly string[];
  /** Absolute base URL to resolve probe paths against. */
  readonly baseUrl?: string;
}

function resolvePath(path: string, baseUrl: string | undefined): string {
  if (baseUrl === undefined) return path;
  return new URL(path, baseUrl).toString();
}

function resolveProbe(probe: AttackProbe, baseUrl: string | undefined): AttackProbe {
  if (baseUrl === undefined) return probe;
  const request = { ...probe.request, path: resolvePath(probe.request.path, baseUrl) };
  const comparison =
    probe.comparison === undefined
      ? undefined
      : { ...probe.comparison, path: resolvePath(probe.comparison.path, baseUrl) };
  return {
    ...probe,
    request,
    ...(comparison !== undefined ? { comparison } : {}),
  };
}

/** Build an engagement plan from the shipped DAST packs. */
export function planFromPacks(input: PlanFromPacksInput): EngagementPlan {
  const allowed = input.classes === undefined ? null : new Set(input.classes);
  const packs = shippedDastPacks()
    .filter((pack) => allowed === null || allowed.has(pack.class))
    .slice()
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  const steps: PlanStep[] = [];
  for (const pack of packs) {
    for (const probe of pack.probes) {
      steps.push({
        id: `${pack.id}:${probe.id}`,
        class: pack.class,
        probe: resolveProbe(probe, input.baseUrl),
      });
    }
  }

  return {
    version: 1,
    id: input.id,
    mandate: input.mandate,
    steps,
  };
}

/** One readable line per step: id, class, oracle, method and path. */
export function planSummary(plan: EngagementPlan): string[] {
  return plan.steps.map(
    (step) =>
      `${step.id} [${step.class}] oracle=${step.probe.oracle} ${step.probe.request.method} ${step.probe.request.path}`,
  );
}
