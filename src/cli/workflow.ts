/**
 * Scan workflow primitives that do not belong to argument parsing or an adapter.
 *
 * A bounded run has two ordering rules: tasks enter in input order and results
 * leave in input order. Once a task rejects, no new task is admitted, but every
 * task that already started is awaited and its rejection is observed. This is
 * deliberately not cancellation: scanner processes still need their own normal
 * shutdown and result handling.
 */

export type JobsParseResult = { value: number } | { error: string };

/** Parse `--jobs` without letting zero, fractions, or non-finite values disable the queue. */
export function parseJobs(raw: string): JobsParseResult {
  const text = raw.trim();
  const value = /^\d+$/.test(text) ? Number(text) : Number.NaN;
  if (!Number.isSafeInteger(value) || value < 1) {
    return { error: `--jobs needs a positive integer, got '${raw}'` };
  }
  return { value };
}

/**
 * Run at most `jobs` tasks concurrently, capped at the number of inputs.
 *
 * A single failure is rethrown unchanged after started work settles. Multiple
 * failures are sorted by input index and surfaced as an AggregateError. Tasks
 * that were never admitted remain unstarted; the caller can account for them
 * from its own queue if it needs to expose that remainder.
 */
export async function runBounded<T, R>(
  inputs: readonly T[],
  jobs: number,
  task: (input: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (!Number.isSafeInteger(jobs) || jobs < 1) {
    throw new RangeError(`jobs needs a positive safe integer, got ${String(jobs)}`);
  }
  if (inputs.length === 0) return [];

  const results = new Array<R>(inputs.length);
  const failures: Array<{ index: number; reason: unknown }> = [];
  const workerCount = Math.min(jobs, inputs.length);
  let cursor = 0;
  let stopped = false;

  const worker = async (): Promise<void> => {
    while (!stopped) {
      const index = cursor;
      cursor += 1;
      if (index >= inputs.length) return;
      try {
        results[index] = await task(inputs[index]!, index);
      } catch (reason) {
        stopped = true;
        failures.push({ index, reason });
      }
    }
  };

  // worker never rejects: every task rejection is captured above, including
  // failures that happen after another worker has already failed.
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  if (failures.length === 1) throw failures[0]!.reason;
  if (failures.length > 1) {
    failures.sort((left, right) => left.index - right.index);
    throw new AggregateError(
      failures.map((failure) => failure.reason),
      `${failures.length} bounded tasks failed`,
    );
  }
  return results;
}
