/**
 * The bounded worker pool.
 *
 * Two properties decide whether it is a pool or a `Promise.all` with extra
 * steps: never more than the asked-for workers in flight, and an output array
 * in input order whatever order the workers finish in. Both are asserted here,
 * the second with delays that make completion order the reverse of input order.
 */

import { describe, expect, it } from 'vitest';
import { MAX_DEFAULT_CONCURRENCY, defaultConcurrency, mapPool } from '../../src/performance/parallel.js';

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

describe('bounded worker pool', () => {
  it('defaults to a small worker count, never more than the cap', () => {
    const workers = defaultConcurrency();
    expect(workers).toBeGreaterThanOrEqual(1);
    expect(workers).toBeLessThanOrEqual(MAX_DEFAULT_CONCURRENCY);
    expect(Number.isInteger(workers)).toBe(true);
  });

  it('returns results in input order when the workers finish in reverse', async () => {
    const items = [0, 1, 2, 3, 4, 5];
    const results = await mapPool(
      items,
      async (item) => {
        // The last item finishes first: completion order is the reverse of input.
        await sleep((items.length - item) * 3);
        return `item-${item}`;
      },
      { concurrency: 6 }
    );

    expect(results).toEqual(items.map((item) => `item-${item}`));
  });

  it('never runs more workers at once than the pool allows', async () => {
    let inFlight = 0;
    let peak = 0;
    const seen: number[] = [];

    await mapPool(
      Array.from({ length: 8 }, (_, index) => index),
      async (item) => {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        seen.push(item);
        await sleep(4);
        inFlight -= 1;
      },
      { concurrency: 2 }
    );

    expect(peak).toBeLessThanOrEqual(2);
    expect(peak).toBeGreaterThanOrEqual(1);
    // Every item ran exactly once.
    expect(seen.sort((a, b) => a - b)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
  });

  it('runs one at a time at concurrency 1', async () => {
    let inFlight = 0;
    let peak = 0;
    await mapPool([1, 2, 3], async () => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await sleep(2);
      inFlight -= 1;
    }, { concurrency: 1 });
    expect(peak).toBe(1);
  });

  it('does not start more workers than there are items', async () => {
    let started = 0;
    const results = await mapPool([7], async (item) => {
      started += 1;
      return item * 2;
    }, { concurrency: 8 });
    expect(started).toBe(1);
    expect(results).toEqual([14]);
  });

  it('answers an empty input without calling the worker', async () => {
    let calls = 0;
    const results = await mapPool([], async () => {
      calls += 1;
      return 1;
    });
    expect(results).toEqual([]);
    expect(calls).toBe(0);
  });

  it('passes each item its own index', async () => {
    const indexes = await mapPool(['a', 'b', 'c'], (_item, index) => index);
    expect(indexes).toEqual([0, 1, 2]);
  });

  it('treats a nonsense concurrency as one worker rather than none', async () => {
    let inFlight = 0;
    let peak = 0;
    await mapPool([1, 2], async () => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await sleep(2);
      inFlight -= 1;
    }, { concurrency: 0 });
    expect(peak).toBe(1);
  });
});
