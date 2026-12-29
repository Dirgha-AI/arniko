/**
 * The code graph, as the `ReachabilityProvider` the judgement contract asks for.
 *
 * This is the one adapter between the graph's vocabulary and the contract's,
 * and the mapping is fixed by ARNI-18:
 *
 * | graph `TraceResult`              | contract `ReachabilityResult`                        |
 * | -------------------------------- | ---------------------------------------------------- |
 * | `unreachable`                    | `analysed`, `reachable: false`                       |
 * | `exploitable` (`evidence: taint`) | `analysed`, `reachable: true`, `sinkConfirmed: true` |
 * | `reachable` (`evidence: callgraph`) | `analysed`, `reachable: true`, `sinkConfirmed: false` |
 * | `not_modelled`                   | `not_modelled`, which J0 resolves to `present`       |
 * | `not_analysed`                   | `inconclusive`, with the graph's reason as support    |
 *
 * Two of those deserve their reason stated, because they look like losses:
 *
 * - The graph's own `exploitable` becomes the contract's **`reachable`**. A
 *   proven taint path is a route a human can walk, and the contract reserves
 *   `exploitable` for executable proof. The stricter meaning is deliberate: the
 *   adapter has nothing that ran an exploit, so it must not claim one.
 * - A call-graph hit becomes **`present`**, not `reachable`: control reaches the
 *   function, but the value path that would make the sink confirmed was not
 *   proven. `sinkConfirmed: false` carries exactly that, and the resolver reads
 *   it as "a scanner reported this, reachability undetermined".
 *
 * Indexing is incremental, so a repository that has already been indexed pays
 * only for the files whose SHA changed. Nothing here runs unless a finding
 * carrying a location asks a question, so a scan with no findings never touches
 * the disk beyond the index it already had.
 */

import path from 'node:path';
import { digest } from '../contract/canonical.js';
import type { AnalysisCoverage } from '../contract/types.js';
import type { ReachabilityProvider, ReachabilityQuery, ReachabilityResult } from '../judge/types.js';
import { buildIndex } from './indexer.js';
import { GRAPH_INDEX_ENV } from './index-location.js';
import { GraphStore, sqliteAvailable } from './store.js';
import { normalizePath, Tracer } from './trace.js';
import type { Graph, TraceResult } from './types.js';

/** The provider's id, as it appears in `engine.judges`. */
export const GRAPH_PROVIDER_ID = 'graph';

/**
 * The version of the thing answering. Bump it when the mapping above or the
 * tracer's answer changes, so a recorded judgement can be re-derived against
 * the analysis that produced it. Version 5 keeps Cairo's bounded calls and
 * absence claims separate from cross-file inference and attribute-only entries.
 * Version 6 excludes Cairo value edges and states its no-entry boundary.
 * Version 7 applies those exclusions and Cairo source selection through
 * canonical, case-insensitive language identity.
 */
export const GRAPH_PROVIDER_VERSION = '7';

export interface GraphProviderOptions {
  /** The repository the findings point into, absolute. */
  root: string;
  /** Where the index lives, from `indexLocation()`. */
  dbPath: string;
  /** Ignore any existing index and parse every file. */
  full?: boolean;
  /**
   * A refusal the caller imposed before the analysis started, reported exactly
   * as if the store could not be opened. Used when the only index location
   * available would write into the tree the caller asked us to leave alone.
   */
  refuse?: string;
}

interface Loaded {
  status: 'ready';
  tracer: Tracer;
  analysisId: string;
  /** The files the analysis actually covers, keyed the way the tracer keys them. */
  files: Set<string>;
  graph: Graph;
  indexMs: number;
  incremental: boolean;
  reparsed: number;
  census: AnalysisCoverage;
}

interface Refused {
  status: 'unavailable';
  reason: string;
}

/**
 * What the analysis did, for a caller that reports coverage. `idle` means no
 * finding ever asked a question, so nothing was indexed.
 */
export type GraphDescription =
  | { status: 'idle' }
  | Refused
  | {
      status: 'ready';
      analysisId: string;
      files: number;
      entries: number;
      sinks: number;
      indexMs: number;
      incremental: boolean;
      reparsed: number;
      /** What the walk saw and what it did not index. */
      census: AnalysisCoverage;
    };

/**
 * The graph's answer, in the contract's vocabulary.
 *
 * Exported so the mapping is testable without a store: give it a `TraceResult`
 * and it returns the provider's answer, with no SQLite in the way.
 */
export function reachabilityFromTrace(trace: TraceResult, analysisId: string): ReachabilityResult {
  if (trace.state === 'not_analysed') {
    // The analysis ran and could not decide about this place. That is
    // `inconclusive` — never `unreachable`, which would be an absence the graph
    // did not establish — and the graph's own reason is the support reference.
    return { status: 'inconclusive', analysisId, reason: trace.reason };
  }

  if (trace.state === 'not_modelled') {
    // A weakness class with no sink kind has no path to walk, so there is
    // neither a route to record nor an exclusion to claim. Reachability simply
    // does not apply, and J0 records the finding as `present`.
    return { status: 'not_modelled', analysisId, reason: trace.reason };
  }

  if (trace.state === 'unreachable') {
    return { status: 'analysed', analysisId, reachable: false, sinkConfirmed: false, path: [] };
  }

  return {
    status: 'analysed',
    analysisId,
    reachable: true,
    sinkConfirmed: trace.evidence === 'taint',
    path: trace.path.map((hop) => ({
      qualifiedName: hop.function,
      file: normalizePath(hop.file),
      line: Math.max(1, hop.line),
      // A hop crossed by a name-uniqueness binding is marked `inferred` and the
      // resolution rule names it, so a route that leans on a matched name reads
      // differently from one an import settled. A binder's proposal would carry
      // its own id; this inference is the resolver's, so there is none to cite.
      inference: hop.inferred ? ('inferred' as const) : ('static' as const),
      bindingId: null,
    })),
  };
}

/**
 * A finding's file, as the index keys it.
 *
 * Scanner output arrives three ways — repo-relative, cwd-relative, absolute —
 * and the index is always repo-relative to the scan target. Each candidate is
 * tried against the files the analysis actually covers; when none matches, the
 * first candidate is returned anyway so the tracer can say "not indexed"
 * instead of the adapter guessing a different file.
 */
export function repoRelative(file: string, root: string, files: ReadonlySet<string>): string {
  const candidates: string[] = [];
  if (path.isAbsolute(file)) {
    const relative = normalizePath(path.relative(root, file));
    candidates.push(relative);
    // A scan target that is one file is indexed under its own name, so an
    // absolute path equal to the target resolves to that name rather than to an
    // empty relative path.
    if (relative === '') candidates.push(normalizePath(path.basename(file)));
  } else {
    candidates.push(normalizePath(file), normalizePath(path.relative(root, path.resolve(file))));
  }
  for (const candidate of candidates) {
    if (files.has(candidate)) return candidate;
  }
  return candidates[0] ?? normalizePath(file);
}

export class GraphReachabilityProvider implements ReachabilityProvider {
  readonly id = GRAPH_PROVIDER_ID;
  readonly version = GRAPH_PROVIDER_VERSION;

  private loading: Promise<Loaded | Refused> | null = null;
  private settled: Loaded | Refused | null = null;

  constructor(private readonly options: GraphProviderOptions) {}

  /**
   * Index and load now, rather than on the first question. Returns the
   * description so a caller can report what the analysis cost; a refusal is
   * recorded, not thrown, because an analysis that did not run is a valid
   * answer every finding can carry.
   */
  async prepare(): Promise<GraphDescription> {
    await this.load();
    return this.describe();
  }

  /** What the analysis did so far. Synchronous: it reports, it never starts work. */
  describe(): GraphDescription {
    if (!this.settled) return { status: 'idle' };
    if (this.settled.status === 'unavailable') return this.settled;
    const graph = this.settled.graph;
    return {
      status: 'ready',
      analysisId: this.settled.analysisId,
      files: this.settled.files.size,
      entries: graph.entries.length,
      sinks: graph.sinks.length,
      indexMs: this.settled.indexMs,
      incremental: this.settled.incremental,
      reparsed: this.settled.reparsed,
      census: this.settled.census,
    };
  }

  async probe(query: ReachabilityQuery): Promise<ReachabilityResult> {
    if (!query.file || query.line === null) {
      // Answered before the graph is touched, because there is nothing to ask it:
      // a package advisory or a manifest entry has no place in the code. Loading
      // the index first would let a broken graph turn a dependency finding into
      // `unknown`, which is a statement about an analysis that was never needed.
      return {
        status: 'not_located',
        reason: 'the finding records no file and line, so no code path can be located or denied: the vulnerable thing is present where the scanner found it',
      };
    }

    const loaded = await this.load();
    // The provider was asked and could not answer: that is a failed analysis, and
    // a finding must not be recorded as "scanner output only" because of it.
    if (loaded.status === 'unavailable') return { status: 'unavailable', reason: loaded.reason, attempted: true };

    const file = repoRelative(query.file, this.options.root, loaded.files);
    const trace = loaded.tracer.trace({ file, line: query.line, cwe: query.rule ?? undefined });
    return reachabilityFromTrace(trace, loaded.analysisId);
  }

  private load(): Promise<Loaded | Refused> {
    this.loading ??= this.build().then((result) => {
      this.settled = result;
      return result;
    });
    return this.loading;
  }

  private async build(): Promise<Loaded | Refused> {
    if (this.options.refuse) return { status: 'unavailable', reason: this.options.refuse };
    if (!sqliteAvailable()) {
      return { status: 'unavailable', reason: `node_sqlite_missing:${process.version}` };
    }

    let store: GraphStore | null = null;
    try {
      const started = Date.now();
      const index = await buildIndex({
        root: this.options.root,
        dbPath: this.options.dbPath,
        full: this.options.full,
      });
      const indexMs = Date.now() - started;

      store = new GraphStore(this.options.dbPath);
      const graph = store.loadGraph(this.options.root);
      const records = [...store.files().values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
      const files = new Set(records.map((record) => record.path));
      if (graph.fns.size === 0) {
        return { status: 'unavailable', reason: 'no_functions_indexed' };
      }

      return {
        status: 'ready',
        tracer: new Tracer(graph),
        analysisId: analysisIdFor(graph, records),
        files,
        graph,
        indexMs,
        incremental: index.incremental,
        reparsed: index.reparsed,
        census: index.census,
      };
    } catch (error) {
      // A graph that could not run is not a graph that found nothing: J0 turns
      // this into `present`, and no finding is ever called unreachable on it.
      return {
        status: 'unavailable',
        reason: `graph_index_failed:${error instanceof Error ? error.message : String(error)} (set ${GRAPH_INDEX_ENV} to a writable directory)${''}`,
      };
    } finally {
      store?.close();
    }
  }
}

/** Opens a provider over a repository and an index file. */
export function openGraphProvider(options: GraphProviderOptions): GraphReachabilityProvider {
  return new GraphReachabilityProvider(options);
}

/**
 * The analysis id every citation for this run points at.
 *
 * Derived from the provider's version and the content of the index — every
 * file's path and SHA, then the shape of the resolved graph — not from a path
 * or a clock: a document must not change because it was produced in a different
 * directory, and two runs over the same repository must serialise
 * byte-identically.
 *
 * Content, not just counts: swapping one resolved call target for another can
 * change a verdict without changing any count, and an analysis id that stayed
 * the same across two contradictory analyses would be evidence of nothing.
 */
function analysisIdFor(graph: Graph, records: readonly { path: string; sha: string }[]): string {
  const key = digest({
    provider: GRAPH_PROVIDER_ID,
    version: GRAPH_PROVIDER_VERSION,
    files: records.map((record) => [record.path, record.sha]),
    functions: [...graph.fns.keys()].sort(),
    edges: graph.callEdges.length,
    valueEdges: graph.valueEdges.length,
    entries: graph.entries.map((entry) => [entry.file, entry.line, entry.detail]),
    sinks: graph.sinks.map((sink) => [sink.file, sink.line, sink.kind]),
  });
  return `graph_${key.replace(/^sha256:/, '').slice(0, 16)}`;
}
