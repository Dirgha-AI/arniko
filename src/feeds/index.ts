/**
 * The feed layer's public face.
 *
 * A scan calls `attachExploitSignals` once, before scoring, with the catalog it
 * has; everything else here exists for `arniko feeds`.
 */

import { cveOf, emptyCatalog, exploitFields, exploitationFor, usable } from './catalog.js';
import { DEFAULT_CACHE_DIR, readCatalog } from './store.js';
import type { FeedCatalog, FeedId, FeedStatus } from './types.js';

export * from './types.js';
export { parseKev, parseEpss, parseNvd } from './parse.js';
export {
  DEFAULT_CACHE_DIR,
  DEFAULT_STALE_HOURS,
  cachedNvdCves,
  digestOf,
  readCatalog,
  readManifest,
  stateOf,
  writeFeed,
  writeNvd,
} from './store.js';
export {
  EPSS_EXPLOIT_THRESHOLD,
  cveOf,
  emptyCatalog,
  exploitationFor,
  exploitFields,
  usable,
} from './catalog.js';
export { EPSS_URL, KEV_URL, NVD_URL, refreshFeeds, type RefreshOptions, type RefreshOutcome } from './refresh.js';

/**
 * The cache directory a scan reads when it is not told otherwise.
 *
 * `.arniko/feeds` is inside the install's own gitignored state, which is where an
 * EPSS snapshot belongs: FIRST publishes the scores free of charge and names no
 * licence that lets a third party redistribute them, so the snapshot is local to
 * the machine that fetched it and is never committed or served.
 */
export function feedCacheDir(): string {
  return process.env['ARNIKO_FEED_CACHE'] ?? DEFAULT_CACHE_DIR;
}

/**
 * Writes the feed conclusion onto every finding that names a CVE, and returns how
 * many it touched.
 *
 * A finding with no CVE is left exactly as it was: no feed can answer for it, and
 * stamping a reason on every SAST finding would be noise in the record rather
 * than evidence about it.
 */
export function attachExploitSignals(
  findings: Array<{ title?: string; ruleId?: string; rule?: string; metadata?: Record<string, unknown> }>,
  catalog: FeedCatalog
): number {
  let attached = 0;
  for (const finding of findings) {
    const cve = cveOf(finding);
    if (!cve) continue;
    const signal = exploitationFor(catalog, cve);
    const fields = exploitFields(signal);
    const nvdRead = signal.nvd ? catalog.status.nvd.read : null;
    finding.metadata = {
      ...(finding.metadata ?? {}),
      ...fields,
      ...(signal.nvd?.cvss
        ? {
            nvdCvssVersion: signal.nvd.cvss.version,
            ...(signal.nvd.cvss.vector ? { nvdCvssVector: signal.nvd.cvss.vector } : {}),
            ...(nvdRead ? { nvdReadAt: nvdRead.readAt } : {}),
          }
        : {}),
    };
    attached += 1;
  }
  return attached;
}

/** One sentence a scan can print: what the exploit factor read, or why it read nothing. */
export function exploitabilitySummary(catalog: FeedCatalog): string {
  const kevOk = usable(catalog, 'kev');
  const epssOk = usable(catalog, 'epss');
  const dates = (feed: FeedId) => {
    const read = catalog.status[feed].read;
    return read?.publishedAt?.slice(0, 10) ?? read?.readAt.slice(0, 10) ?? 'unknown date';
  };
  if (kevOk && epssOk) {
    return `exploitability from CISA KEV ${dates('kev')} and FIRST EPSS ${dates('epss')}`;
  }
  if (epssOk) {
    return `exploitability partly measured: FIRST EPSS ${dates('epss')}; CISA KEV ${catalog.status.kev.reason}`;
  }
  return `exploitability unknown: ${catalog.status.kev.reason}; this is not the same as "not exploited"`;
}

/** The three statuses, in the order a person reads them. */
export function feedStatuses(catalog: FeedCatalog): FeedStatus[] {
  return [catalog.status.kev, catalog.status.epss, catalog.status.nvd];
}

/**
 * The catalog a scan scores against, and the reason it has one.
 *
 * A cache directory that cannot be read at all — a permission bit, a path that is
 * a file — becomes an absent catalog carrying the error rather than an exception
 * out of the scoring path. An exploit feed is not allowed to fail a scan: the scan
 * still has a number to report, and what it loses is the measurement, which is
 * exactly what the reason says.
 */
export function catalogOrEmpty(dir: string = feedCacheDir()): FeedCatalog {
  try {
    return readCatalog({ dir });
  } catch (error) {
    const reason = `the exploit feed cache at ${dir} could not be read: ${error instanceof Error ? error.message : String(error)}`;
    return emptyCatalog(dir, reason);
  }
}
