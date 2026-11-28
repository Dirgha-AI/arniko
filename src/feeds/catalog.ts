/**
 * The join between a finding and the feeds.
 *
 * One function decides what the exploitability factor may say, and it is written
 * so that two questions stay separate: *is this CVE listed as exploited* (the
 * feeds answered) and *did anyone answer at all* (a snapshot was readable). The
 * band `none` means "both feeds were read and neither lists it", which is the
 * only way silence becomes a measurement.
 *
 * The asymmetry between the feeds is deliberate and tested. EPSS can raise the
 * band on its own — a score above the threshold is a measurement whoever else is
 * missing — but it can never lower it, because "EPSS is 0.001" says nothing about
 * whether CISA has added the CVE to KEV. Only KEV can establish `none`.
 */

import type { ExploitationBand, ExploitationSignal, FeedCatalog } from './types.js';

/** The cut point the risk model documents for the EPSS band. */
export const EPSS_EXPLOIT_THRESHOLD = 0.1;

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

/** A shallow copy of a catalog with every feed absent, for a machine that has never refreshed. */
export function emptyCatalog(cacheDir: string, reason: string): FeedCatalog {
  const status = (id: 'kev' | 'epss' | 'nvd') => ({
    id,
    state: 'absent' as const,
    reason,
    read: null,
  });
  return {
    kev: new Map(),
    epss: new Map(),
    nvd: new Map(),
    status: { kev: status('kev'), epss: status('epss'), nvd: status('nvd') },
    cacheDir,
  };
}

/** Whether a feed's snapshot may be used at all: readable, and not beyond its window. */
export function usable(catalog: FeedCatalog, feed: 'kev' | 'epss' | 'nvd'): boolean {
  const state = catalog.status[feed].state;
  return state === 'current' || state === 'stale';
}

/**
 * The CVE a finding is about, when it names one.
 *
 * In practice this is a container scanner's `vulnerabilityId`, which is where
 * Trivy and its peers put the identifier; a rule id or a title that *is* a CVE is
 * also accepted, because several adapters carry no other field. Nothing is
 * inferred from a description: a CVE mentioned in prose is a citation, not the
 * subject of the finding.
 */
export function cveOf(finding: {
  title?: string;
  ruleId?: string;
  rule?: string;
  metadata?: Record<string, unknown> | undefined;
}): string | null {
  const candidates = [
    finding.metadata?.['vulnerabilityId'],
    finding.metadata?.['cve'],
    finding.ruleId,
    finding.rule,
    finding.title,
  ];
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') continue;
    const trimmed = candidate.trim();
    if (CVE_PATTERN.test(trimmed)) return trimmed.toUpperCase();
  }
  return null;
}

/** The exploitability signal for one CVE from the catalog as it stands. */
export function exploitationFor(catalog: FeedCatalog, cve: string | null): ExploitationSignal {
  const unknown = (reason: string): ExploitationSignal => ({
    cve: cve ?? '',
    band: 'unknown',
    source: 'unknown',
    evidence: reason,
    kev: null,
    epss: null,
    nvd: null,
    kevCatalogRead: false,
    epssCatalogRead: false,
  });

  if (!cve) return unknown('the finding names no CVE, so no feed can be consulted');

  const kevUsable = usable(catalog, 'kev');
  const epssUsable = usable(catalog, 'epss');
  const kevEntry = kevUsable ? (catalog.kev.get(cve) ?? null) : null;
  const epssEntry = epssUsable ? (catalog.epss.get(cve) ?? null) : null;
  const nvdEntry = usable(catalog, 'nvd') ? (catalog.nvd.get(cve) ?? null) : null;

  if (kevEntry) {
    return {
      cve,
      band: 'kev',
      source: 'kev',
      evidence: `CISA KEV ${kevDate(catalog)}: added ${kevEntry.dateAdded ?? 'date not stated'}${
        kevEntry.knownRansomware ? ', known ransomware use' : ''
      } (${cve})`,
      kev: kevEntry,
      epss: epssEntry,
      nvd: nvdEntry,
      kevCatalogRead: kevUsable,
      epssCatalogRead: epssUsable,
    };
  }

  if (epssEntry && epssEntry.probability >= EPSS_EXPLOIT_THRESHOLD) {
    return {
      cve,
      band: 'epss',
      source: 'epss',
      evidence: `FIRST EPSS ${epssDate(catalog)}: ${epssEntry.probability.toFixed(3)} probability, ${epssEntry.percentile.toFixed(3)} percentile (${cve})`,
      kev: null,
      epss: epssEntry,
      nvd: nvdEntry,
      kevCatalogRead: kevUsable,
      epssCatalogRead: true,
    };
  }

  // `none` is the claim that neither feed lists the CVE, so it needs both feeds.
  // A readable KEV that does not name the CVE only rules out KEV; if the EPSS file
  // is truncated or missing, a score of 0.9 cannot be ruled out either, and calling
  // that `none` would score a live vulnerability at 0.3 while the evidence claims a
  // measurement. An outage degrades to `unknown` with the reason, always.
  if (!kevUsable) {
    const epssPart = epssEntry
      ? `EPSS ${epssEntry.probability.toFixed(3)} does not establish that no exploit is known`
      : epssUsable
        ? 'EPSS lists no score for it, which is not the same as no exploit'
        : 'and EPSS could not be read either';
    return unknown(`CISA KEV unreadable (${catalog.status.kev.reason}); ${epssPart} (${cve})`);
  }

  if (!epssUsable) {
    return unknown(
      `FIRST EPSS unreadable (${catalog.status.epss.reason}); CISA KEV ${kevDate(catalog)} does not list it, but an EPSS score at or above ${EPSS_EXPLOIT_THRESHOLD} cannot be ruled out (${cve})`
    );
  }

  const epssPart = epssEntry
    ? `FIRST EPSS ${epssDate(catalog)}: ${epssEntry.probability.toFixed(3)}`
    : 'EPSS lists no score';
  return {
    cve,
    band: 'none',
    source: 'exploit-feed',
    evidence: `not in CISA KEV ${kevDate(catalog)}, ${epssPart} (${cve})`,
    kev: null,
    epss: epssEntry,
    nvd: nvdEntry,
    kevCatalogRead: true,
    epssCatalogRead: true,
  };
}

function kevDate(catalog: FeedCatalog): string {
  const read = catalog.status.kev.read;
  if (!read) return '(no snapshot)';
  return read.publishedAt?.slice(0, 10) ?? read.readAt.slice(0, 10);
}

function epssDate(catalog: FeedCatalog): string {
  const read = catalog.status.epss.read;
  if (!read) return '(no snapshot)';
  return read.publishedAt?.slice(0, 10) ?? read.readAt.slice(0, 10);
}

/** The band as the risk model's factor table names it. */
export function factorBand(band: ExploitationBand): 'kev' | 'epss' | 'none' | 'unknown' {
  return band;
}

export interface ExploitFields {
  kev?: boolean;
  epss?: number;
  exploitCve?: string;
  exploitBand?: ExploitationBand;
  exploitEvidence?: string;
  nvdCvss?: number;
}

/**
 * The metadata a scored finding carries once the feeds have been read.
 *
 * These are the exact keys `src/scoring/risk.ts` reads. They are written only
 * when the feeds answered — an absent snapshot writes the reason and no values,
 * so a later reader cannot mistake an unread feed for a negative answer.
 */
export function exploitFields(signal: ExploitationSignal): ExploitFields & { exploitEvidence: string } {
  const fields: ExploitFields & { exploitEvidence: string } = { exploitEvidence: signal.evidence };
  if (signal.cve) fields.exploitCve = signal.cve;
  fields.exploitBand = signal.band;
  // `kev: false` is information only when a KEV catalogue answered. Writing it
  // because the band came from EPSS while the KEV file was unreadable would turn
  // "we could not check" into "it is not on the list".
  if (signal.kevCatalogRead) fields.kev = signal.kev !== null;
  if (signal.epssCatalogRead && signal.epss) fields.epss = signal.epss.probability;
  const nv = signal.nvd?.cvss?.score;
  if (typeof nv === 'number') fields.nvdCvss = nv;
  return fields;
}
