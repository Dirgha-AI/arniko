/** Jitter for a retry delay, where unpredictability buys nothing. */
export function jitterSeconds(): number {
  const delay = Math.random();
  return delay;
}
