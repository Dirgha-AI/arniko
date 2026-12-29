import { describe, expect, it } from 'vitest';
import type { ContractFinding } from '../../src/contract/types.js';
import { filterFindingTime, type FindingTimeEntry } from '../../src/triage/findingTime.js';
import { DELIBERATION_STATUSES, type DeliberationStatus } from '../../src/triage/types.js';

const NOW = new Date('2026-12-29T12:00:00.000Z');
const YESTERDAY = '2026-12-28T12:00:00.000Z';
const LAST_WEEK = '2026-12-22T12:00:00.000Z';

function entry(id: string, observedAt = YESTERDAY, decidedAt?: string, status: DeliberationStatus = 'recorded'): FindingTimeEntry {
  const finding = Object.freeze<ContractFinding>({
    id, scanner: 'test', rule: 'rule.example', severity: 'high', title: id,
    message: 'fixture', location: null, path: null, excerpt: null, remediation: null,
    cwe: null, owasp: null, category: null, ruleSource: null,
    judgement: {
      verdict: 'present', confidence: 'high', rule: 'scanner_reported', evidence: [],
      model: { agreement: 'none', verdict: null, dissent: [] }, disagreement: null, judges: [],
    },
    state: 'present', stateSupport: { kind: 'scanner_output', ref: 'event-1' }, suppression: null,
  });
  return { finding, observedAt, ...(decidedAt === undefined ? {} : { deliberation: { decidedAt, status } }) };
}

const ids = (entries: readonly FindingTimeEntry[]) => entries.map(({ finding }) => finding.id);

describe('filterFindingTime', () => {
  it('distinguishes opened from triaged instead of guessing history from the current scan', () => {
    const entries = [
      entry('opened-old-triaged-new', LAST_WEEK, YESTERDAY),
      entry('opened-new-triaged-old', YESTERDAY, LAST_WEEK),
      entry('never-triaged', YESTERDAY),
    ];
    expect(ids(filterFindingTime(entries, { action: 'opened', window: 'last_day', now: NOW }).qualified)).toEqual([
      'opened-new-triaged-old', 'never-triaged',
    ]);
    expect(ids(filterFindingTime(entries, { action: 'triaged', window: 'last_day', now: NOW }).qualified)).toEqual([
      'opened-old-triaged-new',
    ]);
    expect(filterFindingTime(entries, { action: 'triaged', window: 'last_day', now: NOW }).excluded.map(({ reason }) => reason)).toEqual([
      'triaged_outside_window', 'triaged_at_missing',
    ]);
  });

  it('selects elapsed 24-hour, seven-day, thirty-day and all-time windows with consistent boundaries', () => {
    const boundary = entry('boundary', '2026-12-28T12:00:00.000Z');
    const outside = entry('outside', '2026-10-31T11:59:59.999Z');
    const week = entry('week', '2026-12-22T12:00:00.000Z');
    const month = entry('month', '2026-11-29T12:00:00.000Z');
    const oldest = entry('oldest', '2026-11-28T11:59:59.999Z');
    const entries = [outside, boundary, week, month, oldest];
    expect(ids(filterFindingTime(entries, { action: 'opened', window: 'last_day', now: NOW }).qualified)).toEqual([
      'boundary',
    ]);
    expect(ids(filterFindingTime(entries, { action: 'opened', window: 'last_7_days', now: NOW }).qualified)).toEqual([
      'boundary', 'week',
    ]);
    expect(ids(filterFindingTime(entries, { action: 'opened', window: 'last_30_days', now: NOW }).qualified)).toEqual([
      'boundary', 'week', 'month',
    ]);
    expect(ids(filterFindingTime(entries, { action: 'opened', window: 'all_time', now: NOW }).qualified)).toEqual([
      'outside', 'boundary', 'week', 'month', 'oldest',
    ]);
    expect(ids(filterFindingTime(entries, { action: 'triaged', window: 'last_7_days', now: NOW }).qualified)).toEqual([]);
  });

  it('retains invalid, future and absent selected timestamps as explained exclusions', () => {
    const entries = [entry('invalid', '2026-02-29T00:00:00.000Z'), entry('future', '2026-12-30T12:00:00.000Z'), entry('untriaged')];
    const opened = filterFindingTime(entries, { action: 'opened', window: 'all_time', now: NOW });
    expect(opened.excluded).toEqual([
      { entry: entries[0], reason: 'observed_at_invalid' },
      { entry: entries[1], reason: 'observed_at_future' },
    ]);
    expect(filterFindingTime(entries, { action: 'triaged', window: 'all_time', now: NOW }).excluded.map(({ reason }) => reason)).toEqual([
      'triaged_at_missing', 'triaged_at_missing', 'triaged_at_missing',
    ]);
    expect(filterFindingTime([entry('bad', YESTERDAY, 'bad')], { action: 'triaged', window: 'last_day', now: NOW }).excluded[0]?.reason).toBe('triaged_at_invalid');
    expect(filterFindingTime([entry('future', YESTERDAY, '2030-01-01T00:00:00Z')], { action: 'triaged', window: 'last_day', now: NOW }).excluded[0]?.reason).toBe('triaged_at_future');
    expect(filterFindingTime([entry('date-only', '2026-12-28')], { action: 'opened', window: 'all_time', now: NOW }).excluded[0]?.reason).toBe('observed_at_invalid');
    expect(filterFindingTime([entry('sub-millisecond-future', '2026-12-29T12:00:00.000000001Z')], { action: 'opened', window: 'all_time', now: NOW }).excluded[0]?.reason).toBe('observed_at_invalid');
  });

  it('rejects normalized time components, leap seconds and unknown local offsets', () => {
    const invalid = [
      '2026-12-28T24:00:00Z',
      '2026-12-28T23:60:00Z',
      '2026-12-28T23:59:60Z',
      '2026-12-28T12:00:00+24:00',
      '2026-12-28T12:00:00+00:60',
      '2026-12-28T12:00:00-00:00',
    ];
    const result = filterFindingTime(invalid.map((timestamp) => entry(timestamp, timestamp)), {
      action: 'opened', window: 'all_time', now: NOW,
    });
    expect(result.qualified).toEqual([]);
    expect(result.excluded.map(({ reason }) => reason)).toEqual(invalid.map(() => 'observed_at_invalid'));
    expect(ids(filterFindingTime([
      entry('latest-time', '2026-12-28T23:59:59.999Z'),
      entry('one-digit-fraction', '2026-12-28T12:00:00.1Z'),
      entry('two-digit-fraction', '2026-12-28T12:00:00.12Z'),
      entry('positive-offset', '2026-12-28T12:00:00+23:59'),
      entry('negative-offset', '2026-12-28T12:00:00-23:59'),
      entry('known-utc-offset', '2026-12-28T12:00:00+00:00'),
    ], { action: 'opened', window: 'all_time', now: NOW }).qualified)).toEqual([
      'latest-time', 'one-digit-fraction', 'two-digit-fraction',
      'positive-offset', 'negative-offset', 'known-utc-offset',
    ]);
  });

  it('rejects malformed filter arguments rather than substituting a clock or default window', () => {
    expect(() => filterFindingTime([], { action: 'opened', window: 'last_day', now: new Date('bad') })).toThrow(/now/);
    expect(() => filterFindingTime([], { action: 'opened', window: 'forever' as 'all_time', now: NOW })).toThrow(/window/);
    expect(() => filterFindingTime([], { action: 'both' as 'opened', window: 'last_day', now: NOW })).toThrow(/action/);
  });

  it('selects only recorded local deliberations as triaged, including a recorded partial observation', () => {
    const entries = DELIBERATION_STATUSES.map((status) => entry(status, YESTERDAY, YESTERDAY, status));
    const result = filterFindingTime(entries, { action: 'triaged', window: 'last_day', now: NOW });
    expect(ids(result.qualified)).toEqual(['recorded', 'partial']);
    expect(result.excluded).toEqual(entries.filter(({ finding }) => !['recorded', 'partial'].includes(finding.id)).map((entry) => ({
      entry,
      reason: 'triaged_not_recorded',
    })));
  });

  it('excludes every unsuccessful deliberation before classifying its timestamp', () => {
    const timestamps = [
      { label: 'missing', value: undefined, recordedReason: 'triaged_at_missing' },
      { label: 'invalid', value: 'bad', recordedReason: 'triaged_at_invalid' },
      { label: 'future', value: '2026-12-30T12:00:00.000Z', recordedReason: 'triaged_at_future' },
      { label: 'outside', value: '2020-01-01T00:00:00.000Z', recordedReason: 'triaged_outside_window' },
    ] as const;
    const entries = DELIBERATION_STATUSES.flatMap((status) => timestamps.map(({ label, value }) => ({
      ...entry(`${status}-${label}`),
      deliberation: { status, decidedAt: value as string },
    })));
    const result = filterFindingTime(entries, { action: 'triaged', window: 'last_day', now: NOW });
    expect(result.qualified).toEqual([]);
    expect(result.excluded.map(({ reason }) => reason)).toEqual(DELIBERATION_STATUSES.flatMap((status) => (
      timestamps.map(({ recordedReason }) => (
        status === 'recorded' || status === 'partial' ? recordedReason : 'triaged_not_recorded'
      ))
    )));
  });

  it('attributes missing observations to the opened action, not triage', () => {
    const entries = [undefined, null].map((observedAt, index) => ({ ...entry(`missing-${index}`), observedAt })) as unknown as FindingTimeEntry[];
    expect(filterFindingTime(entries, { action: 'opened', window: 'all_time', now: NOW }).excluded.map(({ reason }) => reason)).toEqual([
      'observed_at_missing', 'observed_at_missing',
    ]);
  });

  it('keeps finding identities and evidence unchanged and does not mutate the caller input', () => {
    const entries = [entry('retained'), entry('outside', '2020-01-01T00:00:00.000Z')];
    const snapshot = JSON.stringify(entries);
    const result = filterFindingTime(entries, { action: 'opened', window: 'last_day', now: NOW });
    expect(result.qualified[0]?.finding).toBe(entries[0]?.finding);
    expect(result.qualified[0]?.finding.state).toBe('present');
    expect(result.qualified[0]?.finding.stateSupport.ref).toBe('event-1');
    expect(JSON.stringify(entries)).toBe(snapshot);
  });
});
