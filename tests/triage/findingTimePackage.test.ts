import { describe, expect, it } from 'vitest';
import {
  filterFindingTime as packageFilterFindingTime,
  type FindingTimeAction,
  type FindingTimeEntry,
  type FindingTimeExclusion,
  type FindingTimeExclusionReason,
  type FindingTimeFilter,
  type FindingTimeFilterResult,
  type FindingTimeWindow,
} from '../../src/index.js';
import type { ContractFinding } from '../../src/contract/types.js';
import { filterFindingTime } from '../../src/triage/findingTime.js';

describe('finding-time package surface', () => {
  it('exports the helper and every public input, result and exclusion type from the package root', () => {
    const finding = { id: 'package-root' } as ContractFinding;
    const entry: FindingTimeEntry = { finding, observedAt: null };
    const action: FindingTimeAction = 'opened';
    const window: FindingTimeWindow = 'all_time';
    const filter: FindingTimeFilter = { action, window, now: new Date('2026-12-29T12:00:00.000Z') };
    const result: FindingTimeFilterResult = packageFilterFindingTime([entry], filter);
    const exclusion: FindingTimeExclusion | undefined = result.excluded[0];
    const reason: FindingTimeExclusionReason | undefined = exclusion?.reason;
    expect(packageFilterFindingTime).toBe(filterFindingTime);
    expect(exclusion?.entry).toBe(entry);
    expect(reason).toBe('observed_at_missing');
  });
});
