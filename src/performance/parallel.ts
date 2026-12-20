/**
 * A bounded worker pool for per-file scan work.
 *
 * The scan path runs many independent jobs over one tree - parsing files,
 * matching a rule pack, probing a graph - and the useful number of them at once
 * is the cores available, not a large fan-out. On a two-core host two CPU-bound
 * workers is the most that can make progress; more only adds context switches
 * and makes each job slower.
 *
 * Results are slotted by input index, so a caller that merges them gets the
 * input order whatever order the workers finished in. Determinism is a property
 * of the shape here, not of the workers' timing.
 */

import { availableParallelism, cpus } from 'node:os';

export interface PoolOptions {
  /** Workers to run at once. Defaults to `defaultConcurrency()`. */
  concurrency?: number;
}

/**
 * The most workers a default run starts.
 *
 * It is a cap and not the number itself: a 64-core build server does not need
 * 64 file readers for one scan, and every extra worker is memory and scheduler
 * pressure on the host. Four keeps one scan modest on a big box and two on the
 * two-core host this suite runs on.
 */
export const MAX_DEFAULT_CONCURRENCY = 4;

/** A sensible worker count for this machine: cores, clamped to 1..4. */
export function defaultConcurrency(): number {
  let cores = 1;
  try {
    cores = typeof availableParallelism === 'function' ? availableParallelism() : cpus().length;
  } catch {
    // A host that cannot answer is treated as the smallest one, not as huge.
    cores = 1;
  }
  if (!Number.isFinite(cores) || cores < 1) cores = 1;
  return Math.max(1, Math.min(MAX_DEFAULT_CONCURRENCY, Math.floor(cores)));
}

/**
 * Runs `worker` over every item with at most `concurrency` in flight.
 *
 * The returned array is indexed like `items`: `results[i]` is the answer for
 * `items[i]` however long it took relative to its neighbours. An error from a
 * worker rejects the returned promise after the other workers finish the item
 * they are on; no new items are started.
 */
export async function mapPool<T, R>(
  items: readonly T[],
  worker: (item: T, index: number) => Promise<R> | R,
  options: PoolOptions = {}
): Promise<R[]> {
  const total = items.length;
  if (total === 0) return [];

  const requested = Math.floor(options.concurrency ?? defaultConcurrency());
  const limit = Number.isFinite(requested) && requested >= 1 ? requested : 1;
  const workers = Math.max(1, Math.min(limit, total));
  const results = new Array<R>(total);
  let next = 0;

  const run = async (): Promise<void> => {
    for (;;) {
      const index = next;
      next += 1;
      if (index >= total) return;
      results[index] = await worker(items[index] as T, index);
    }
  };

  await Promise.all(Array.from({ length: workers }, () => run()));
  return results;
}
