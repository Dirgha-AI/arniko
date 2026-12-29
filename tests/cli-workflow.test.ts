import { describe, expect, it, vi } from 'vitest';
import { parseJobs, runBounded } from '../src/cli/workflow.js';

function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('parseJobs', () => {
  it('accepts only positive safe integers', () => {
    expect(parseJobs('1')).toEqual({ value: 1 });
    expect(parseJobs('  8  ')).toEqual({ value: 8 });
    for (const raw of ['', '0', '-1', '+2', '1.5', '1e2', 'NaN', 'Infinity', 'many', '9007199254740992']) {
      expect(parseJobs(raw), raw).toHaveProperty('error');
    }
  });
});

describe('runBounded', () => {
  it('bounds active work and returns results in input order, not completion order', async () => {
    let active = 0;
    let maximumActive = 0;
    const started: number[] = [];
    const delays = [18, 1, 8, 0, 3];

    const results = await runBounded(['a', 'b', 'c', 'd', 'e'], 2, async (value, index) => {
      started.push(index);
      active += 1;
      maximumActive = Math.max(maximumActive, active);
      try {
        await new Promise((resolve) => setTimeout(resolve, delays[index]));
        return value.toUpperCase();
      } finally {
        active -= 1;
      }
    });

    expect(maximumActive).toBe(2);
    expect(started).toEqual([0, 1, 2, 3, 4]);
    expect(results).toEqual(['A', 'B', 'C', 'D', 'E']);
  });

  it('clamps worker creation to the task count and handles an empty queue', async () => {
    let active = 0;
    let maximumActive = 0;
    const results = await runBounded([0, 1, 2], 100, async (value) => {
      active += 1;
      maximumActive = Math.max(maximumActive, active);
      await Promise.resolve();
      active -= 1;
      return value;
    });
    expect(maximumActive).toBe(3);
    expect(results).toEqual([0, 1, 2]);

    let calls = 0;
    await expect(runBounded([], 2, async () => { calls += 1; })).resolves.toEqual([]);
    expect(calls).toBe(0);
  });

  it('refuses an invalid programmatic limit before starting work', async () => {
    for (const jobs of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      let calls = 0;
      await expect(runBounded([1], jobs, async () => { calls += 1; })).rejects.toThrow(RangeError);
      expect(calls).toBe(0);
    }
  });

  it('stops admitting after a rejection and waits for every started task to settle', async () => {
    const first = deferred<void>();
    const third = deferred<void>();
    const failure = new Error('scanner failed');
    const started: number[] = [];
    const finished: number[] = [];
    let settled = false;

    const running = runBounded([0, 1, 2, 3], 3, async (index) => {
      started.push(index);
      if (index === 0) await first.promise;
      if (index === 1) throw failure;
      if (index === 2) await third.promise;
      finished.push(index);
      return index;
    });
    void running.then(() => { settled = true; }, () => { settled = true; });

    await vi.waitFor(() => expect(started).toEqual([0, 1, 2]));
    await new Promise((resolve) => setImmediate(resolve));
    expect(settled).toBe(false);

    third.resolve();
    first.resolve();
    await expect(running).rejects.toBe(failure);
    expect(finished).toEqual([2, 0]);
    expect(started).toEqual([0, 1, 2]);
  });

  it('observes multiple in-flight rejections and reports them in input order', async () => {
    const first = deferred<void>();
    const second = deferred<void>();
    const firstFailure = new Error('first input failed');
    const secondFailure = new Error('second input failed');
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
    process.on('unhandledRejection', onUnhandled);

    try {
      const running = runBounded([0, 1, 2], 2, async (index) => {
        if (index === 0) await first.promise;
        if (index === 1) await second.promise;
        throw index === 0 ? firstFailure : secondFailure;
      });
      second.reject(secondFailure);
      first.reject(firstFailure);

      const error = await running.catch((reason: unknown) => reason);
      expect(error).toBeInstanceOf(AggregateError);
      expect((error as AggregateError).errors).toEqual([firstFailure, secondFailure]);
      await new Promise((resolve) => setImmediate(resolve));
      await new Promise((resolve) => setImmediate(resolve));
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
});
