/**
 * Deployment context: how exposed a service actually is, measured from manifests.
 *
 * ```ts
 * const topology = await buildTopology('.');
 * topology.services[0]?.exposure; // { value: 1, label: 'internet-facing', provenance }
 *
 * const provider = await ManifestExposureProvider.load('.');
 * provider.resolve({ path: 'src/api/handler.ts' }); // the factor that finding scores with
 * ```
 *
 * Inputs are Kubernetes manifests, docker-compose files and Dockerfiles. No cloud
 * API, no cluster access, no runtime telemetry: see `scoring-adapter.ts` for how
 * this plugs into the factor model in `src/scoring` when that lands.
 */

export { buildTopology } from './topology.js';
export { parseKubernetes } from './kubernetes.js';
export { parseCompose, isComposeFile } from './compose.js';
export { parseDockerfiles, isDockerfile } from './dockerfile.js';
export { discover } from './discover.js';
export { loadMappingFile, mapServiceToCode, MAPPING_FILE } from './mapping.js';
export { EXPOSURE_SCALE, exposureFactor, exposureForFile, exposureForFindings, unknownExposure } from './exposure.js';
export { ManifestExposureProvider } from './scoring-adapter.js';
export type { ExposureProvider, ExposureQuery, ExposureVerdict } from './scoring-adapter.js';
export { renderTopologyText, topologyToJson } from './render.js';
export type * from './types.js';
