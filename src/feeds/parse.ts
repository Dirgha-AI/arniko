/**
 * Parsers for the three feeds, as pure functions over bytes.
 *
 * Each one is strict about the thing that has bitten this repository before: a
 * body that does not parse must fail loudly, because a feed that answers with
 * something unreadable and is read as "nothing is listed" silently turns every
 * CVE in the world into "not known exploited". Nothing here repairs a document,
 * coerces a type, or returns a partial result with a shrug.
 */

import { gunzipSync } from 'node:zlib';
import { FeedFormatError, type EpssEntry, type KevEntry, type NvdEntry } from './types.js';

/** JSON.parse that reports the feed rather than the byte offset. */
function parseJson(feed: 'kev' | 'nvd', text: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new FeedFormatError(feed, `body is not JSON (${error instanceof Error ? error.message : String(error)})`);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new FeedFormatError(feed, 'body is JSON but not an object');
  }
  return value as Record<string, unknown>;
}

function str(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/** The CISA KEV catalogue. */
export function parseKev(text: string): { entries: Map<string, KevEntry>; publishedAt: string | null } {
  const body = parseJson('kev', text);
  const list = body['vulnerabilities'];
  if (!Array.isArray(list)) {
    throw new FeedFormatError('kev', 'no `vulnerabilities` array');
  }
  if (list.length === 0) {
    throw new FeedFormatError('kev', '`vulnerabilities` is empty, which would read as "nothing is exploited"');
  }

  const declared = body['count'];
  if (typeof declared === 'number' && declared !== list.length) {
    throw new FeedFormatError('kev', `declares ${declared} vulnerabilities but carries ${list.length}`);
  }

  const entries = new Map<string, KevEntry>();
  for (const [index, item] of list.entries()) {
    if (typeof item !== 'object' || item === null) {
      throw new FeedFormatError('kev', `vulnerabilities[${index}] is not an object`);
    }
    const record = item as Record<string, unknown>;
    const cve = str(record['cveID']);
    if (!cve) throw new FeedFormatError('kev', `vulnerabilities[${index}] has no cveID`);
    entries.set(cve.toUpperCase(), {
      cve: cve.toUpperCase(),
      dateAdded: str(record['dateAdded']),
      dueDate: str(record['dueDate']),
      knownRansomware: String(record['knownRansomwareCampaignUse'] ?? '').toLowerCase() === 'known',
      vendorProject: str(record['vendorProject']),
      product: str(record['product']),
      name: str(record['vulnerabilityName']),
    });
  }

  return { entries, publishedAt: str(body['dateReleased']) };
}

/** The FIRST EPSS score file, gzipped or plain. */
export function parseEpss(bytes: Buffer): { entries: Map<string, EpssEntry>; publishedAt: string | null } {
  // The published file is `epss_scores-YYYY-MM-DD.csv.gz`. A file that starts
  // with the gzip magic is decompressed; anything else is read as CSV, which
  // keeps a hand-written fixture usable without pretending it is compressed.
  const text = bytes[0] === 0x1f && bytes[1] === 0x8b ? gunzipSync(bytes).toString('utf8') : bytes.toString('utf8');

  let publishedAt: string | null = null;
  const entries = new Map<string, EpssEntry>();
  let header: string[] | null = null;

  for (const line of text.split(/\r?\n/)) {
    if (line.length === 0) continue;
    const cells = line.split(',');
    // The published header is `#,cve,epss,percentile` and therefore starts with
    // `#`, the same character the model-version comment starts with. The header is
    // the line that names a `cve` column; everything else starting with `#` is the
    // metadata the file carries above it.
    const looksLikeHeader = cells.some((cell) => cell.trim().toLowerCase() === 'cve');
    if (line.startsWith('#') && !(header === null && looksLikeHeader)) {
      const match = /score_date:([^,\s]+)/.exec(line);
      if (match?.[1]) publishedAt = match[1];
      continue;
    }
    if (header === null) {
      // A fixture may drop the index column, so the CVE column is found by name
      // rather than by position.
      const cveColumn = cells.indexOf('cve');
      if (cveColumn === -1) throw new FeedFormatError('epss', `first non-comment row is not a header: ${line}`);
      header = cells;
      continue;
    }
    const cve = cells[header.indexOf('cve')]?.toUpperCase();
    const probability = Number(cells[header.indexOf('epss')]);
    const percentile = Number(cells[header.indexOf('percentile')]);
    if (!cve || !/^CVE-\d{4}-\d{4,}$/.test(cve)) {
      throw new FeedFormatError('epss', `row is not a CVE: ${line}`);
    }
    if (!Number.isFinite(probability) || probability < 0 || probability > 1) {
      throw new FeedFormatError('epss', `${cve} has an epss that is not a probability: ${cells.join(',')}`);
    }
    if (!Number.isFinite(percentile) || percentile < 0 || percentile > 1) {
      throw new FeedFormatError('epss', `${cve} has a percentile outside 0–1: ${cells.join(',')}`);
    }
    entries.set(cve, { cve, probability, percentile });
  }

  if (header === null) throw new FeedFormatError('epss', 'no header row');
  if (entries.size === 0) {
    throw new FeedFormatError('epss', 'no score rows, which would read as "no CVE has a score"');
  }
  return { entries, publishedAt };
}

/** CVSS metric arrays NVD 2.0 may carry, newest version first. */
const NVD_METRIC_KEYS = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'] as const;

/** One NVD 2.0 `/rest/json/cves/2.0` response, holding the CVEs the caller asked for. */
export function parseNvd(text: string): Map<string, NvdEntry> {
  const body = parseJson('nvd', text);
  const list = body['vulnerabilities'];
  if (!Array.isArray(list)) throw new FeedFormatError('nvd', 'no `vulnerabilities` array');

  const entries = new Map<string, NvdEntry>();
  for (const [index, item] of list.entries()) {
    const cveRecord = (item as { cve?: Record<string, unknown> } | null)?.cve;
    if (!cveRecord || typeof cveRecord !== 'object') {
      throw new FeedFormatError('nvd', `vulnerabilities[${index}] carries no cve object`);
    }
    const cve = str(cveRecord['id'])?.toUpperCase();
    if (!cve) throw new FeedFormatError('nvd', `vulnerabilities[${index}] has no id`);

    entries.set(cve, {
      cve,
      cvss: highestCvss(cveRecord['metrics']),
      publishedAt: str(cveRecord['published']),
      lastModifiedAt: str(cveRecord['lastModified']),
    });
  }
  return entries;
}

/**
 * The highest base score NVD carries for a CVE, with the metric it came from.
 *
 * NVD carries several roots' scores for one CVE — a CNA's CVSS 4.0, NIST's own
 * 3.1, a CISA-ADP enrichment — and since April 2026 it does not re-score what a
 * CNA already scored. Taking the maximum and naming the source is the only
 * reading that neither invents a score nor lets a missing NIST metric read as an
 * unscored CVE.
 */
function highestCvss(metrics: unknown): NvdEntry['cvss'] {
  if (typeof metrics !== 'object' || metrics === null) return null;
  const record = metrics as Record<string, unknown>;
  let best: NvdEntry['cvss'] = null;
  for (const key of NVD_METRIC_KEYS) {
    const list = record[key];
    if (!Array.isArray(list)) continue;
    for (const metric of list) {
      const data = (metric as { cvssData?: Record<string, unknown> } | null)?.cvssData;
      if (!data || typeof data !== 'object') continue;
      const score = Number(data['baseScore']);
      if (!Number.isFinite(score) || score < 0 || score > 10) continue;
      if (best && best.score >= score) continue;
      best = {
        version: String(data['version'] ?? key),
        score,
        vector: str(data['vectorString']),
        source: String((metric as { source?: unknown }).source ?? 'nvd'),
      };
    }
  }
  return best;
}
