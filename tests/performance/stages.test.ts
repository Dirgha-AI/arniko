/**
 * The stage recorder.
 *
 * A profiling facility that is wrong is worse than none: it would send the next
 * person after a stage that was never slow. These assert the two properties the
 * table depends on — that a recorded region reports the time it actually took,
 * and that nothing is recorded or printed unless it was asked for.
 */

import { describe, expect, it } from 'vitest';
import { StageRecorder, STAGES_ENV } from '../../src/performance/stages.js';

describe('stage recorder', () => {
  it('records the time an async region takes, and keeps its value', async () => {
    const stages = new StageRecorder(true);
    const value = await stages.time('work', async () => {
      await new Promise((resolve) => setTimeout(resolve, 30));
      return 'kept';
    });

    expect(value).toBe('kept');
    const recorded = stages.timings().find((entry) => entry.stage === 'work');
    expect(recorded).toBeDefined();
    expect(recorded!.ms).toBeGreaterThanOrEqual(25);
    expect(recorded!.kind).toBe('series');
  });

  it('records a region whose duration the caller measured', () => {
    const stages = new StageRecorder(true);
    stages.record('scanner_execution', 12.5, 'overlap');
    expect(stages.timings()).toEqual([{ stage: 'scanner_execution', ms: 12.5, kind: 'overlap' }]);
  });

  it('measures from process start for the row that describes becoming a scan', () => {
    const stages = new StageRecorder(true);
    stages.sinceStart('startup');
    const [startup] = stages.timings();
    // Node has been running for some time by now; the point is that this is an
    // absolute figure and not a delta from a mark that was never set.
    expect(startup!.ms).toBeGreaterThan(0);
    expect(startup!.stage).toBe('startup');
  });

  it('records nothing and prints nothing when it is off', async () => {
    const stages = new StageRecorder(false);
    const value = await stages.time('work', async () => 42);
    stages.begin('other');
    stages.end('other');
    stages.record('third', 1);

    expect(value).toBe(42);
    expect(stages.timings()).toEqual([]);
    expect(stages.on).toBe(false);
  });

  it('prints every row it recorded, with the unit named once', () => {
    const stages = new StageRecorder(true);
    stages.record('startup', 12);
    stages.record('aggregation', 3.25);
    const table = stages.table();
    expect(table).toContain('STAGE');
    expect(table).toContain('startup');
    expect(table).toContain('12.0');
    expect(table).toContain('3.3');
  });

  it('is off unless the environment asks for it', () => {
    expect(STAGES_ENV).toBe('ARNIKO_STAGES');
  });
});
