import type { ContractFinding } from '../contract/types.js';
import type { DeliberationRecord } from './types.js';

/** Local observation history; the scan contract deliberately does not invent it. */
export interface FindingTimeEntry<F extends ContractFinding = ContractFinding> {
  finding: F;
  observedAt: string | null | undefined;
  deliberation?: Pick<DeliberationRecord, 'decidedAt' | 'status'> | null;
}
export type FindingTimeAction = 'opened' | 'triaged';
export type FindingTimeWindow = 'last_day' | 'last_7_days' | 'last_30_days' | 'all_time';
export type FindingTimeExclusionReason =
  | 'observed_at_missing' | 'observed_at_invalid' | 'observed_at_future' | 'observed_outside_window'
  | 'triaged_at_missing' | 'triaged_at_invalid' | 'triaged_at_future' | 'triaged_outside_window'
  | 'triaged_not_recorded';
export interface FindingTimeExclusion<F extends ContractFinding = ContractFinding> {
  entry: FindingTimeEntry<F>;
  reason: FindingTimeExclusionReason;
}
export interface FindingTimeFilterResult<F extends ContractFinding = ContractFinding> {
  qualified: FindingTimeEntry<F>[];
  excluded: FindingTimeExclusion<F>[];
}
export interface FindingTimeFilter {
  action: FindingTimeAction;
  window: FindingTimeWindow;
  now: Date;
}

const HOUR = 60 * 60 * 1000;
const WINDOWS: Record<FindingTimeWindow, number | null> = {
  last_day: 24 * HOUR,
  last_7_days: 7 * 24 * HOUR,
  last_30_days: 30 * 24 * HOUR,
  all_time: null,
};

const INSTANT = /^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;

function parseTimestamp(value: string | null | undefined): number | null {
  if (typeof value !== 'string') return null;
  const match = INSTANT.exec(value);
  if (match === null) return null;
  const hour = Number(match[2]);
  const minute = Number(match[3]);
  const second = Number(match[4]);
  const offset = match[5] ?? '';
  if (hour > 23 || minute > 59 || second > 59) return null;
  if (offset !== 'Z' && (
    offset === '-00:00' || Number(offset.slice(1, 3)) > 23 || Number(offset.slice(4, 6)) > 59
  )) return null;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return null;
  // Date.parse normalizes impossible calendar dates. Do not launder one into evidence.
  const calendarDate = match[1] ?? '';
  const calendarDay = Date.parse(`${calendarDate}T00:00:00.000Z`);
  if (!Number.isFinite(calendarDay) || new Date(calendarDay).toISOString().slice(0, 10) !== calendarDate) return null;
  return parsed;
}

/**
 * Select one local time action before any facet is applied to `qualified`.
 * The absence of local observation history is not silently inferred from a scan.
 */
export function filterFindingTime<F extends ContractFinding>(
  entries: readonly FindingTimeEntry<F>[],
  filter: FindingTimeFilter,
): FindingTimeFilterResult<F> {
  const now = filter.now.getTime();
  if (!Number.isFinite(now)) throw new TypeError('now must be a valid Date');
  if (filter.action !== 'opened' && filter.action !== 'triaged') {
    throw new TypeError(`unsupported time action: ${String(filter.action)}`);
  }
  if (!Object.hasOwn(WINDOWS, filter.window)) {
    throw new TypeError(`unsupported finding-time window: ${String(filter.window)}`);
  }
  const qualified: FindingTimeEntry<F>[] = [];
  const excluded: FindingTimeExclusion<F>[] = [];
  const duration = WINDOWS[filter.window];
  for (const entry of entries) {
    const timestamp = filter.action === 'opened' ? entry.observedAt : entry.deliberation?.decidedAt;
    const parsed = parseTimestamp(timestamp);
    let reason: FindingTimeExclusionReason | null;
    if (filter.action === 'triaged' && entry.deliberation != null &&
      entry.deliberation.status !== 'recorded' && entry.deliberation.status !== 'partial') {
      reason = 'triaged_not_recorded';
    }
    else if (timestamp === undefined || timestamp === null) reason = filter.action === 'opened' ? 'observed_at_missing' : 'triaged_at_missing';
    else if (parsed === null) reason = filter.action === 'opened' ? 'observed_at_invalid' : 'triaged_at_invalid';
    else if (parsed > now) reason = filter.action === 'opened' ? 'observed_at_future' : 'triaged_at_future';
    else if (duration !== null && parsed < now - duration) {
      reason = filter.action === 'opened' ? 'observed_outside_window' : 'triaged_outside_window';
    } else reason = null;
    if (reason === null) qualified.push(entry);
    else excluded.push({ entry, reason });
  }
  return { qualified, excluded };
}
