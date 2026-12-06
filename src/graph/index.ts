/**
 * Public surface of the code graph.
 *
 * Two callers: the `arniko graph` commands, and a scan, which reaches the graph
 * only through `openScanGraph` and the `ReachabilityProvider` in `provider.ts`.
 * Deleting `src/graph/`, its tests and the handful of lines listed in
 * `README.md` removes it completely.
 */

export { buildIndex, scanRepository } from './indexer.js';
export type { IndexOptions, IndexResult, IndexTimings } from './indexer.js';
export { GraphStore, sqliteAvailable } from './store.js';
export { GRAPH_INDEX_DIR, GRAPH_DB_FILE, GRAPH_INDEX_ENV, indexLocation } from './index-location.js';
export type { IndexLocation, IndexLocationOptions } from './index-location.js';
export {
  GraphReachabilityProvider,
  openGraphProvider,
  reachabilityFromTrace,
  repoRelative,
  GRAPH_PROVIDER_ID,
  GRAPH_PROVIDER_VERSION,
} from './provider.js';
export type { GraphDescription, GraphProviderOptions } from './provider.js';
export {
  GRAPH_ENV,
  INDEX_INSIDE_TARGET,
  graphCacheRoot,
  graphMode,
  isInside,
  openScanGraph,
  processIndexLocation,
  resolveGraph,
} from './scan.js';
export type { GraphChoice, GraphMode, ScanGraphOptions } from './scan.js';
export { Tracer, normalizePath, stateLabel, fnLabel } from './trace.js';
export { annotateFinding, annotateFindings, summarize } from './classify.js';
export type { AnnotatedFinding, GraphAnnotation, StateSummary } from './classify.js';
export { handleGraphCommand } from './cli.js';
export { classifyDepReachability, classifyDependencyReachability } from './depReachability.js';
export type {
  DepAdvisoryInput,
  DepReachabilityOptions,
  DepReachabilityResult,
  DepReachabilityState,
  DepSourceFile,
} from './depReachability.js';
export { assembleGraph, resolveBindings, Resolver } from './build.js';
export { createSinkMatcher, SINK_CWE, CWE_TO_SINK_KINDS, sinkKindsForCwe, cweNumber } from './sinks.js';
export { isSourceCall } from './sources.js';
export type * from './types.js';
