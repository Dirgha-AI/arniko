/**
 * The metrics this process exports.
 *
 * Declared once, at import, so a scrape returns the whole set from the first
 * request rather than appearing metric by metric as features are exercised.
 * Every label value comes from a fixed vocabulary in the code — a route
 * pattern, a scanner name, a severity, an HTTP status — never from a request.
 */

import { MetricsRegistry, type Counter, type Gauge, type Histogram } from './metrics.js';
import { describeScanners } from './scannerHealth.js';

/** The bounded vocabulary for `arniko_scanner_skipped_total`'s reason label. */
export type SkipReason = 'binary_missing' | 'disabled' | 'unavailable_service' | 'unknown_scanner' | 'other';

/**
 * Classifies a scanner's skip reason.
 *
 * Deliberately crude and closed: anything not recognised is `other`, so the
 * label set cannot grow with the text an adapter happens to write.
 */
export function skipReasonClass(reason: string | undefined): SkipReason {
  const text = (reason ?? '').toLowerCase();
  if (!text) return 'other';
  if (text.includes('not found') || text.includes('not installed') || text.includes('cli not')) return 'binary_missing';
  if (text.includes('disabled')) return 'disabled';
  if (text.includes('unknown scanner')) return 'unknown_scanner';
  if (text.includes('endpoint') || text.includes('api key') || text.includes('token') || text.includes('unavailable'))
    return 'unavailable_service';
  return 'other';
}

export const registry = new MetricsRegistry();

export const httpRequests: Counter = registry.counter(
  'arniko_http_requests_total',
  'HTTP requests by method, matched route pattern and status code.',
  ['method', 'route', 'status']
);

export const httpRequestDuration: Histogram = registry.histogram(
  'arniko_http_request_duration_seconds',
  'HTTP request duration by method and matched route pattern.',
  ['method', 'route']
);

export const scansStarted: Counter = registry.counter(
  'arniko_scans_started_total',
  'Scans accepted by the orchestrator.'
);

export const scansFinished: Counter = registry.counter(
  'arniko_scans_finished_total',
  'Scans that reached a terminal status.',
  ['status']
);

export const scanDuration: Histogram = registry.histogram(
  'arniko_scan_duration_seconds',
  'Wall-clock duration of a completed scan, all scanners included.',
  [],
  [0.1, 0.5, 1, 5, 15, 30, 60, 300, 900]
);

export const scansActive: Gauge = registry.gauge(
  'arniko_scans_active',
  'Scans accepted and not yet finished.'
);

export const scanQueueDepth: Gauge = registry.gauge(
  'arniko_scan_queue_depth',
  'Scanner tasks queued behind the concurrency limit; a queue that keeps growing is a stuck scan.'
);

export const scannersRunning: Gauge = registry.gauge(
  'arniko_scanners_running',
  'Scanner processes running right now.'
);

export const scannerRuns: Counter = registry.counter(
  'arniko_scanner_runs_total',
  'Scanner invocations by scanner and outcome.',
  ['scanner', 'status']
);

/**
 * Why a scanner did not run, as a label.
 *
 * The adapters write a human sentence with an install hint in it — useful on a
 * finding, useless as a label. This counter takes one of five fixed classes so
 * a dashboard can say "nine scanners are not installed" without one series per
 * distinct sentence.
 */
export const scannerSkips: Counter = registry.counter(
  'arniko_scanner_skipped_total',
  'Scanner invocations that produced no scan, by scanner and reason class.',
  ['scanner', 'reason']
);

export const scannerDuration: Histogram = registry.histogram(
  'arniko_scanner_duration_seconds',
  'Duration of one scanner invocation by scanner.',
  ['scanner'],
  [0.1, 0.5, 1, 5, 15, 30, 60, 300, 900]
);

export const findingsFound: Counter = registry.counter(
  'arniko_findings_total',
  'Findings produced, by severity. Counts findings, never their contents.',
  ['severity']
);

export const scansRejected: Counter = registry.counter(
  'arniko_scans_rejected_total',
  'Scans refused because the process is shutting down.'
);

export const shuttingDown: Gauge = registry.gauge(
  'arniko_shutdown_in_progress',
  '1 while drained for shutdown, 0 otherwise.'
);

// Gauges are seeded with a zero series so a scrape of a fresh process reports
// "no work", not "no such metric": an absent gauge reads as a broken exporter.
scansActive.set({}, 0);
scanQueueDepth.set({}, 0);
scannersRunning.set({}, 0);
shuttingDown.set({}, 0);

export const scannerAvailable: Gauge = registry.gauge(
  'arniko_scanner_available',
  '1 when a scanner has its local prerequisite on this host, 0 when it does not. Service-backed scanners are absent: their reachability is not this process\'s to claim.',
  ['scanner']
);

const processStartSeconds = Math.floor(Date.now() / 1000);
const processStart: Gauge = registry.gauge(
  'arniko_process_start_time_seconds',
  'Unix time the process started, in seconds.'
);
const processUptime: Gauge = registry.gauge(
  'arniko_process_uptime_seconds',
  'Seconds since the process started.'
);
const residentMemory: Gauge = registry.gauge(
  'arniko_process_resident_memory_bytes',
  'Resident set size of the process.'
);
const heapUsed: Gauge = registry.gauge(
  'arniko_nodejs_heap_used_bytes',
  'V8 heap in use.'
);

processStart.set({}, processStartSeconds);

/**
 * Brings `arniko_scanner_available` up to date from the cached probes.
 *
 * Called by a scrape as well as by `/health`: a deployment whose Prometheus
 * server never touches `/health` — which is the normal arrangement, they are
 * different consumers — would otherwise export no scanner series at all. The
 * PATH lookups behind this are cached for 30 seconds, so a scrape loop costs
 * one stat per installed binary per interval, not one subprocess per scanner.
 */
export function refreshScannerAvailability(): void {
  for (const status of describeScanners()) {
    if (status.available === null) continue;
    scannerAvailable.set({ scanner: status.scanner }, status.available ? 1 : 0);
  }
}

/** Refreshes the readings that describe the process rather than the work. */
export function updateProcessMetrics(now: number = Date.now()): void {
  processUptime.set({}, Math.max(0, (now - processStartSeconds * 1000) / 1000));
  const memory = process.memoryUsage();
  residentMemory.set({}, memory.rss);
  heapUsed.set({}, memory.heapUsed);
}

/** The registry as Prometheus text, with every live reading brought current. */
export function renderMetrics(now: number = Date.now()): string {
  updateProcessMetrics(now);
  refreshScannerAvailability();
  return registry.render();
}
