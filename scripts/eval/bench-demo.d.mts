/**
 * Types for `bench-demo.mjs`: the pure percentile helper the test imports.
 * The script's main body runs only when it is executed, not on import.
 */
export interface TimingSummary {
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
}

/** Percentiles for a non-empty list of durations in ms; throws on an empty list. */
export function summarise(msList: readonly number[]): TimingSummary;
