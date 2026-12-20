/**
 * The incremental scan: a file is scanned once per version of it.
 *
 * Each file is reduced to a content-addressed key (tool, rule pack, config,
 * bytes), and the answer for that key is kept in a `ContentAddressedCache`.
 * A rerun over an unchanged tree reads every entry and scans nothing; an
 * edited file is the only one whose key changed, so it is the only one the
 * scanner runs on. The result says how many files were reused and how many
 * were scanned, because "the scan was fast" and "the scan skipped everything"
 * are the same duration and must not be the same sentence.
 *
 * Findings are normalised before they are stored: the reportable fields only,
 * deduplicated by a fingerprint, sorted so two runs of the same input produce
 * the same array. A credential's raw value is never part of that shape.
 *
 * The merged output is in input file order, then in the order the per-file
 * answers were normalised, whatever order the workers finished in.
 */

import { createHash } from 'node:crypto';
import { ContentAddressedCache, cacheKey, canonicalJson } from './cache.js';
import { mapPool } from './parallel.js';

/**
 * A finding in its reportable form: what fired, where, how serious, and a
 * fingerprint that identifies it across reruns.
 */
export interface NormalizedFinding {
  tool: string;
  ruleId: string;
  severity: string;
  file?: string;
  line?: number;
  message: string;
  /** Stable for the same finding in the same place; the dedup identity. */
  fingerprint: string;
}

/** What a scanner hands over before the fingerprint is computed. */
export type FindingInput = Omit<NormalizedFinding, 'fingerprint'> & { fingerprint?: string };

/** The identity of one finding: the fields that make two of them the same. */
export function findingFingerprint(finding: Omit<NormalizedFinding, 'fingerprint'>): string {
  const identity = {
    tool: finding.tool,
    ruleId: finding.ruleId,
    severity: finding.severity,
    file: finding.file ?? null,
    line: finding.line ?? null,
    message: finding.message,
  };
  return createHash('sha256').update(canonicalJson(identity), 'utf8').digest('hex');
}

function compareFindings(a: NormalizedFinding, b: NormalizedFinding): number {
  const file = (a.file ?? '').localeCompare(b.file ?? '');
  if (file !== 0) return file;
  const line = (a.line ?? 0) - (b.line ?? 0);
  if (line !== 0) return line;
  const rule = a.ruleId.localeCompare(b.ruleId);
  if (rule !== 0) return rule;
  return a.fingerprint.localeCompare(b.fingerprint);
}

/**
 * Deduplicates and sorts findings into one deterministic array.
 *
 * Two findings with the same fingerprint are the same finding: a rule that
 * reports a file once per matching line pattern, or a scanner that emitted the
 * same row twice, collapses here rather than in every consumer.
 */
export function normaliseFindings(findings: readonly FindingInput[]): NormalizedFinding[] {
  const unique = new Map<string, NormalizedFinding>();
  for (const input of findings) {
    const base: Omit<NormalizedFinding, 'fingerprint'> = {
      tool: input.tool,
      ruleId: input.ruleId,
      severity: input.severity,
      ...(input.file !== undefined ? { file: input.file } : {}),
      ...(input.line !== undefined ? { line: input.line } : {}),
      message: input.message,
    };
    const fingerprint = input.fingerprint ?? findingFingerprint(base);
    if (!unique.has(fingerprint)) unique.set(fingerprint, { ...base, fingerprint });
  }
  return [...unique.values()].sort(compareFindings);
}

/** One file handed to the incremental scan. */
export interface IncrementalFile {
  path: string;
  content: string | Uint8Array;
}

export interface IncrementalOptions<F> {
  files: readonly IncrementalFile[];
  cache: ContentAddressedCache<F[]>;
  /** Producer name and version. Part of every key. */
  tool: string;
  /** Rule pack or snapshot version. Part of every key. */
  ruleset: string;
  /** Options that change the answer. Part of every key. */
  config?: unknown;
  /**
   * Scans one file. Its answer is cached under that file's key, so it must
   * depend only on the inputs in the key - never on another file's results or
   * on state that changed since the key was computed.
   */
  scan: (file: IncrementalFile, index: number) => Promise<F[]> | F[];
  /** Workers at once. Defaults to `defaultConcurrency()`. */
  concurrency?: number;
  /**
   * `record` (the default) keeps going after a file's scan throws and reports
   * it; `throw` stops the run at the first failure.
   */
  onError?: 'record' | 'throw';
}

export interface IncrementalFileResult<F> {
  path: string;
  findings: F[];
  /** True when the answer came from the cache and the scanner did not run. */
  reused: boolean;
  /** Why this file's scan failed. Its findings are then empty and nothing was cached. */
  error?: string;
}

export interface IncrementalResult<F> {
  /** Every file's findings, in input order. */
  findings: F[];
  files: IncrementalFileResult<F>[];
  /** Files answered from the cache. */
  reused: number;
  /** Files the scanner ran on (including the ones that failed). */
  scanned: number;
  /** Scanned files that threw. Their answers were not cached. */
  failed: number;
}

/**
 * Scans only the files whose key is not in the cache.
 *
 * A failed scan is never cached: the next run tries it again, because an error
 * is not an answer. Duplicate content at two paths shares a key and therefore
 * an answer; a `scan` callback whose answer names the path must fold the path
 * into `config` or return path-free findings.
 */
export async function incrementalScan<F>(options: IncrementalOptions<F>): Promise<IncrementalResult<F>> {
  const { files, cache, tool, ruleset, config, scan, concurrency, onError = 'record' } = options;
  const results: Array<IncrementalFileResult<F> | undefined> = new Array(files.length);
  const pending: Array<{ file: IncrementalFile; index: number; key: string }> = [];

  files.forEach((file, index) => {
    const key = cacheKey({
      tool,
      ruleset,
      ...(config !== undefined ? { config } : {}),
      content: file.content,
    });
    const cached = cache.get(key);
    if (cached !== undefined) {
      results[index] = { path: file.path, findings: cached, reused: true };
      return;
    }
    pending.push({ file, index, key });
  });

  const scanned = await mapPool(
    pending,
    async (item) => {
      try {
        const findings = await scan(item.file, item.index);
        cache.set(item.key, findings);
        return { ...item, findings, error: undefined as string | undefined };
      } catch (error) {
        if (onError === 'throw') throw error;
        return {
          ...item,
          findings: [] as F[],
          error: error instanceof Error ? error.message : String(error),
        };
      }
    },
    { ...(concurrency !== undefined ? { concurrency } : {}) }
  );

  for (const entry of scanned) {
    results[entry.index] = {
      path: entry.file.path,
      findings: entry.findings,
      reused: false,
      ...(entry.error !== undefined ? { error: entry.error } : {}),
    };
  }

  // Every index was set by one of the two paths above; the fallback is there
  // for the type, not because a hole is reachable.
  const ordered = results.map(
    (entry, index): IncrementalFileResult<F> => entry ?? { path: files[index]?.path ?? '', findings: [], reused: false }
  );

  return {
    findings: ordered.flatMap((entry) => entry.findings),
    files: ordered,
    reused: ordered.filter((entry) => entry.reused).length,
    scanned: pending.length,
    failed: ordered.filter((entry) => entry.error !== undefined).length,
  };
}
